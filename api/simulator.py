"""Background Event Simulator Service (Phase 2C).

Supports Replay mode (0.2-25 events/s, domain weights, 0-20% attack ratio, seed),
Campaign mode (INTRUSION-01, NORMALDAY-01 with stage_delay_seconds), and
Attack Burst (N attack events of a chosen domain).
All events pass through `modules.pipeline_core.process_event(..., source="simulator")`.
"""

from datetime import datetime, timezone
from pathlib import Path
import threading
import time
from typing import Any, Callable, Dict, List, Literal, Optional
import joblib
import numpy as np
from pydantic import BaseModel, Field, field_validator
from sklearn.model_selection import train_test_split

import config
from modules.analytics import record_simulator_annotation
from modules.cyber_range import (
    generate_multi_stage_intrusion_campaign,
    generate_normal_operations_day,
)
from modules.dataset_loader import load_raw_data
from modules.host_dataset_generator import generate_host_events
from modules.iam_dataset_generator import generate_iam_events
from modules.ingestion import normalize_events
from modules.pipeline_core import process_event

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE_DIR = PROJECT_ROOT / "data" / "cache"
SIM_POOL_SEED = 9001  # Distinct from training seed (42)


SIMULATOR_MAX_RATE: float = float(getattr(config, "SIMULATOR_MAX_RATE", 8.0))


class ReplayConfig(BaseModel):
    mode: Literal["replay"] = "replay"
    rate: float = Field(default=2.0, ge=0.2, le=SIMULATOR_MAX_RATE)
    domain_weights: Dict[Literal["NETWORK", "HOST", "IAM"], float] = Field(
        default_factory=lambda: {"NETWORK": 0.4, "HOST": 0.3, "IAM": 0.3}
    )
    attack_ratio: float = Field(default=0.05, ge=0.0, le=0.20)
    seed: int = Field(default=2026)

    @field_validator("domain_weights")
    @classmethod
    def check_weights(cls, v: Dict[str, float]) -> Dict[str, float]:
        if not v or any(val < 0 for val in v.values()) or sum(v.values()) <= 0:
            raise ValueError("domain_weights must have non-negative values summing > 0.")
        return v


class CampaignConfig(BaseModel):
    mode: Literal["campaign"] = "campaign"
    campaign: Literal["INTRUSION-01", "NORMALDAY-01"] = "INTRUSION-01"
    stage_delay_seconds: float = Field(default=1.0, ge=0.0, le=60.0)


class BurstRequest(BaseModel):
    domain: Literal["NETWORK", "HOST", "IAM"]
    count: int = Field(default=5, ge=1, le=500)
    seed: int = Field(default=2026)


def _split_pool(events: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    benign: List[Dict[str, Any]] = []
    attack: List[Dict[str, Any]] = []
    for ev in events:
        if ev.get("is_malicious") == 1 or (ev.get("label") not in (None, "BENIGN")):
            attack.append(ev)
        else:
            benign.append(ev)
    return {"benign": benign, "attack": attack}


def build_or_load_pools(cache_dir: Path = DEFAULT_CACHE_DIR) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Builds or loads cached event pools under `data/cache/`."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    net_cache = cache_dir / "network_pool_20k.pkl"
    host_cache = cache_dir / "host_pool.pkl"
    iam_cache = cache_dir / "iam_pool.pkl"

    if net_cache.exists():
        net_pool = joblib.load(net_cache)
    else:
        raw_csv = PROJECT_ROOT / "data" / "raw" / "Tuesday-WorkingHours.pcap_ISCX.csv"
        all_net = normalize_events(load_raw_data(raw_csv))
        labels = [e["label"] for e in all_net]
        sample_size = min(20000, len(all_net) - 1)
        sampled, _, _, _ = train_test_split(
            all_net, labels, train_size=sample_size, stratify=labels, random_state=SIM_POOL_SEED
        )
        net_pool = _split_pool(sampled)
        joblib.dump(net_pool, net_cache)

    if host_cache.exists():
        host_pool = joblib.load(host_cache)
    else:
        host_events = generate_host_events(
            n_events=5000, attack_ratio=0.10, random_state=SIM_POOL_SEED
        ).to_dict(orient="records")
        host_pool = _split_pool(host_events)
        joblib.dump(host_pool, host_cache)

    if iam_cache.exists():
        iam_pool = joblib.load(iam_cache)
    else:
        iam_events = generate_iam_events(
            n_events=5000, attack_ratio=0.10, random_state=SIM_POOL_SEED + 1
        ).to_dict(orient="records")
        iam_pool = _split_pool(iam_events)
        joblib.dump(iam_pool, iam_cache)

    return {"NETWORK": net_pool, "HOST": host_pool, "IAM": iam_pool}


class SimulatorService:
    """Thread-safe background event simulator with IDLE/RUNNING/PAUSED lifecycle."""

    def __init__(
        self,
        *,
        models: Dict[str, Any],
        db_path: str,
        write_lock: threading.Lock,
        event_bus: Any,
        llm_worker: Any = None,
        cache_dir: Path = DEFAULT_CACHE_DIR,
        pools: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
        auto_build_pools: bool = True,
    ) -> None:
        self._models = models
        self._db_path = db_path
        self._write_lock = write_lock
        self._event_bus = event_bus
        self._llm_worker = llm_worker
        self._cache_dir = cache_dir
        self._sleep = sleep_fn
        self._clock = clock_fn

        self._lock = threading.RLock()
        self._state: str = "IDLE"
        self._config: Dict[str, Any] = ReplayConfig().model_dump()
        self._events_emitted: int = 0
        self._errors: int = 0
        self._last_error: Optional[str] = None
        self._started_at: Optional[str] = None

        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = not paused
        self._worker_thread: Optional[threading.Thread] = None

        self._pools_ready = threading.Event()
        self._pools: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
        self._pool_thread: Optional[threading.Thread] = None

        if pools is not None:
            self._pools = pools
            self._pools_ready.set()
        elif auto_build_pools:
            self._pool_thread = threading.Thread(
                target=self._init_pools_bg, daemon=True, name="sim-pool-builder"
            )
            self._pool_thread.start()

    def _init_pools_bg(self) -> None:
        try:
            self._pools = build_or_load_pools(self._cache_dir)
        except Exception as exc:
            with self._lock:
                self._last_error = f"Pool build error: {exc}"
        finally:
            self._pools_ready.set()

    def ensure_pools(self, timeout: float = 60.0) -> None:
        if not self._pools_ready.is_set():
            if self._pool_thread is None:
                self._init_pools_bg()
            else:
                self._pools_ready.wait(timeout=timeout)

    def status(self) -> Dict[str, Any]:
        with self._lock:
            uptime_sec = 0.0
            if self._started_at and self._state in ("RUNNING", "PAUSED"):
                try:
                    dt = datetime.fromisoformat(self._started_at)
                    uptime_sec = max(0.0, round((datetime.now(timezone.utc) - dt).total_seconds(), 1))
                except Exception:
                    uptime_sec = 0.0
            return {
                "state": self._state,
                "config": dict(self._config),
                "max_rate": SIMULATOR_MAX_RATE,
                "events_emitted": self._events_emitted,
                "uptime_seconds": uptime_sec,
                "queue_depth": 0,
                "errors": self._errors,
                "last_error": self._last_error,
                "started_at": self._started_at,
                "pools_ready": self._pools_ready.is_set(),
            }

    def _publish_status(self) -> None:
        if self._event_bus is not None:
            self._event_bus.publish("simulator.status", self.status())

    def _emit_one(
        self,
        domain: str,
        event: Dict[str, Any],
        campaign_id: Optional[str] = None,
        campaign_stage: Optional[str] = None,
    ) -> Dict[str, Any]:
        ev_copy = dict(event)
        with self._write_lock:
            res = process_event(
                domain,
                ev_copy,
                models=self._models,
                db_path=self._db_path,
                source="simulator",
                campaign_id=campaign_id,
                campaign_stage=campaign_stage,
            )

        with self._lock:
            self._events_emitted += 1

        if self._event_bus is not None:
            self._event_bus.publish(
                "decision.created",
                {
                    "audit_id": res["audit_id"],
                    "domain": res["domain"],
                    "event_id": res["event_id"],
                    "action": res["gate"].get("final_action"),
                    "tier": res["gate"].get("autonomy_tier"),
                    "risk_level": res["risk"].get("risk_level"),
                    "source": "simulator",
                },
            )
            if res.get("execution") and res["execution"].get("executed"):
                self._event_bus.publish("execution", res["execution"])
            if res.get("incident") is not None:
                self._event_bus.publish("incident.updated", res["incident"])

        if (
            self._llm_worker is not None
            and res["gate"].get("autonomy_tier") == "ASSIST"
            and res["risk"].get("risk_level") == "HIGH"
        ):
            self._llm_worker.enqueue(res["audit_id"], auto=True)

        return res

    def _sample_event(
        self, rng: np.random.Generator, domain: str, attack_ratio: float
    ) -> Dict[str, Any]:
        pool = self._pools.get(domain, {"benign": [], "attack": []})
        want_attack = bool(rng.random() < attack_ratio)
        candidates = pool["attack"] if (want_attack and pool["attack"]) else (pool["benign"] or pool["attack"])
        if not candidates:
            raise RuntimeError(f"Simulator pool for domain '{domain}' is empty.")
        idx = int(rng.integers(0, len(candidates)))
        ev = dict(candidates[idx])
        ev["event_id"] = int(rng.integers(100_000, 999_999_999))
        return ev

    def _run_replay(self, cfg: ReplayConfig) -> None:
        self.ensure_pools()
        rng = np.random.default_rng(cfg.seed)
        domains = list(cfg.domain_weights.keys())
        weights = np.array([cfg.domain_weights[d] for d in domains], dtype=float)
        probs = weights / weights.sum()
        interval = 1.0 / cfg.rate

        while not self._stop_event.is_set():
            self._pause_event.wait(timeout=0.2)
            if self._stop_event.is_set():
                break
            if not self._pause_event.is_set():
                continue

            t0 = self._clock()
            try:
                dom = str(rng.choice(domains, p=probs))
                ev = self._sample_event(rng, dom, cfg.attack_ratio)
                self._emit_one(dom, ev)
            except Exception as exc:
                with self._lock:
                    self._errors += 1
                    self._last_error = str(exc)

            elapsed = self._clock() - t0
            remaining = interval - elapsed
            if remaining > 0 and not self._stop_event.is_set():
                self._sleep(remaining)

        with self._lock:
            if self._state != "IDLE":
                self._state = "IDLE"
        self._publish_status()

    def _run_campaign(self, cfg: CampaignConfig) -> None:
        self.ensure_pools()
        if cfg.campaign == "INTRUSION-01":
            stages = generate_multi_stage_intrusion_campaign()
        else:
            stages = generate_normal_operations_day()

        for idx, stage in enumerate(stages):
            while not self._pause_event.is_set() and not self._stop_event.is_set():
                self._pause_event.wait(timeout=0.1)
            if self._stop_event.is_set():
                break

            try:
                self._emit_one(
                    stage["source_agent"],
                    stage["event"],
                    campaign_id=cfg.campaign,
                    campaign_stage=f"Stage {stage['stage_number']}: {stage['stage_name']}",
                )
            except Exception as exc:
                with self._lock:
                    self._errors += 1
                    self._last_error = str(exc)

            if idx < len(stages) - 1 and cfg.stage_delay_seconds > 0 and not self._stop_event.is_set():
                self._sleep(cfg.stage_delay_seconds)

        with self._lock:
            self._state = "IDLE"
        self._publish_status()

    def start(self, config: ReplayConfig | CampaignConfig) -> Dict[str, Any]:
        with self._lock:
            if self._state == "RUNNING":
                return self.status()
            if self._state == "PAUSED":
                self._pause_event.set()
                self._state = "RUNNING"
                st = self.status()
                self._publish_status()
                return st

            self._stop_event.clear()
            self._pause_event.set()
            self._state = "RUNNING"
            self._config = config.model_dump()
            self._started_at = datetime.now(timezone.utc).isoformat()
            target = self._run_replay if isinstance(config, ReplayConfig) else self._run_campaign
            self._worker_thread = threading.Thread(
                target=target, args=(config,), daemon=True, name="sim-worker"
            )
            self._worker_thread.start()
        record_simulator_annotation(self._db_path, "SIMULATOR_START", detail=config.mode)
        self._publish_status()
        return self.status()

    def pause(self) -> Dict[str, Any]:
        with self._lock:
            if self._state == "RUNNING":
                self._pause_event.clear()
                self._state = "PAUSED"
        self._publish_status()
        return self.status()

    def resume(self) -> Dict[str, Any]:
        with self._lock:
            if self._state == "PAUSED":
                self._pause_event.set()
                self._state = "RUNNING"
        self._publish_status()
        return self.status()

    def stop(self, timeout: float = 5.0) -> Dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            self._pause_event.set()
            t = self._worker_thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout)
        with self._lock:
            was_running = self._state != "IDLE"
            self._state = "IDLE"
            self._worker_thread = None
        if was_running:
            record_simulator_annotation(self._db_path, "SIMULATOR_STOP")
        self._publish_status()
        return self.status()

    def burst(self, req: BurstRequest) -> Dict[str, Any]:
        self.ensure_pools()
        rng = np.random.default_rng(req.seed)
        pool = self._pools.get(req.domain, {"benign": [], "attack": []})
        attacks = pool["attack"] or pool["benign"]
        if not attacks:
            raise RuntimeError(f"No attack samples available for domain '{req.domain}'.")
        audit_ids: List[int] = []
        for _ in range(req.count):
            idx = int(rng.integers(0, len(attacks)))
            ev = dict(attacks[idx])
            ev["event_id"] = int(rng.integers(100_000, 999_999_999))
            res = self._emit_one(req.domain, ev)
            audit_ids.append(int(res["audit_id"]))
        return {"domain": req.domain, "count": len(audit_ids), "audit_ids": audit_ids}
