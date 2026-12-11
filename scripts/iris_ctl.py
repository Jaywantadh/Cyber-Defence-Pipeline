"""Single-command build, activation, and deactivation for IRIS (API + Next.js production build)."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = PROJECT_ROOT / "web"
LOGS_DIR = PROJECT_ROOT / "logs"
PID_FILE = LOGS_DIR / ".iris_pids.json"
DEFAULT_DB = PROJECT_ROOT / "data" / "demo" / "audit_demo.db"

KNOWN_DEFAULTS = frozenset({
    "admin", "password", "changeme", "123456", "12345678",
    "admin123", "password123", "default", "secret", "root",
})


def _load_dotenv() -> Dict[str, str]:
    env_path = PROJECT_ROOT / ".env"
    loaded: Dict[str, str] = {}
    if not env_path.exists():
        return loaded
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        loaded[k] = v
    return loaded


def _build_env(args: argparse.Namespace) -> Dict[str, str]:
    env = os.environ.copy()
    for k, v in _load_dotenv().items():
        env.setdefault(k, v)

    api_port = int(getattr(args, "api_port", 8000))
    web_port = int(getattr(args, "web_port", 3000))
    db_path = getattr(args, "db", None) or env.get("DB_PATH") or str(DEFAULT_DB)

    pw = (getattr(args, "password", None) or env.get("ADMIN_PASSWORD") or env.get("DEMO_PASSWORD") or "").strip()
    if pw:
        env["ADMIN_PASSWORD"] = pw
        env["DEMO_PASSWORD"] = pw

    env.setdefault("ADMIN_USERNAME", "admin")
    env["DB_PATH"] = db_path
    env["GUI_ORIGIN"] = f"http://localhost:{web_port}"
    env["API_ORIGIN"] = f"http://127.0.0.1:{api_port}"
    env["NEXT_PUBLIC_API_ORIGIN"] = f"http://localhost:{api_port}"
    env.setdefault("DISABLE_LLM", "1")
    env.setdefault("NOTIFICATIONS_DISABLED", "1")
    env.setdefault("COOKIE_SECURE", "false")
    if not env.get("JWT_SECRET"):
        env["JWT_SECRET"] = secrets.token_hex(32)
    return env


def _validate_password(env: Dict[str, str]) -> str:
    pw = (env.get("ADMIN_PASSWORD") or "").strip()
    if not pw:
        raise SystemExit(
            "ERROR: Set ADMIN_PASSWORD (or DEMO_PASSWORD, or pass --password <strong-password>)."
        )
    if len(pw) < 8 or pw.lower() in KNOWN_DEFAULTS:
        raise SystemExit(
            "ERROR: Password is too short (<8 chars) or a known default. Use a stronger password."
        )
    return pw


def _npm_cmd() -> str:
    return "npm.cmd" if os.name == "nt" else "npm"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
        )
        return str(pid) in (res.stdout or "")
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _kill_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            text=True,
        )
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
            time.sleep(0.5)
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def _probe_http(url: str, timeout: float = 2.0) -> Optional[int]:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return None


def _wait_ready(url: str, label: str, timeout_s: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        code = _probe_http(url, timeout=2.0)
        if code is not None and 200 <= code < 400:
            return
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {label} at {url}")


def _tail(path: Path, lines: int = 30) -> str:
    if not path.exists():
        return "(no log output)"
    content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(content[-lines:])


def cmd_build(args: argparse.Namespace) -> int:
    env = _build_env(args)
    print("[iris] Building production Next.js frontend...")
    res = subprocess.run([_npm_cmd(), "run", "build"], cwd=str(WEB_DIR), env=env)
    if res.returncode != 0:
        print("[iris] Frontend build failed.", file=sys.stderr)
        return res.returncode

    db_path = Path(env["DB_PATH"])
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    if getattr(args, "seed", False) and not db_path.exists():
        _validate_password(env)
        print(f"[iris] Seeding demo database at {db_path}...")
        seed_res = subprocess.run(
            [
                sys.executable, "-m", "scripts.seed_demo",
                "--events", "400", "--days", "7", "--seed", "7",
                "--db", str(db_path),
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
        )
        if seed_res.returncode != 0:
            return seed_res.returncode
    print("[iris] Build complete.")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    if PID_FILE.exists():
        state = json.loads(PID_FILE.read_text(encoding="utf-8"))
        api_alive = _is_pid_alive(int(state.get("api_pid", 0)))
        web_alive = _is_pid_alive(int(state.get("web_pid", 0)))
        if api_alive or web_alive:
            print(
                f"[iris] Already running (api_pid={state.get('api_pid')}, web_pid={state.get('web_pid')}). "
                f"Run 'down' first or use 'restart'."
            )
            return 0
        PID_FILE.unlink(missing_ok=True)

    env = _build_env(args)
    _validate_password(env)

    db_path = Path(env["DB_PATH"])
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    if not db_path.exists():
        print(f"[iris] Database {db_path} not found; seeding demo DB (400 events)...")
        seed_res = subprocess.run(
            [
                sys.executable, "-m", "scripts.seed_demo",
                "--events", "400", "--days", "7", "--seed", "7",
                "--db", str(db_path),
            ],
            cwd=str(PROJECT_ROOT),
            env=env,
        )
        if seed_res.returncode != 0:
            return seed_res.returncode

    build_id = WEB_DIR / ".next" / "BUILD_ID"
    if args.rebuild or not build_id.exists():
        rc = cmd_build(args)
        if rc != 0:
            return rc

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    api_log = LOGS_DIR / "iris_api.log"
    web_log = LOGS_DIR / "iris_web.log"
    api_port = int(args.api_port)
    web_port = int(args.web_port)

    popen_kwargs: Dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    else:
        popen_kwargs["start_new_session"] = True

    api_fh = api_log.open("w", encoding="utf-8")
    web_fh = web_log.open("w", encoding="utf-8")

    print(f"[iris] Starting API (single worker) on http://127.0.0.1:{api_port} ...")
    api_proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn", "api.main:app",
            "--host", "127.0.0.1", "--port", str(api_port), "--workers", "1",
        ],
        cwd=str(PROJECT_ROOT),
        env=env,
        stdout=api_fh,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        **popen_kwargs,
    )

    print(f"[iris] Starting Next.js production server on http://localhost:{web_port} ...")
    web_proc = subprocess.Popen(
        [_npm_cmd(), "run", "start", "--", "-p", str(web_port)],
        cwd=str(WEB_DIR),
        env=env,
        stdout=web_fh,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        **popen_kwargs,
    )

    PID_FILE.write_text(
        json.dumps(
            {
                "api_pid": api_proc.pid,
                "web_pid": web_proc.pid,
                "api_port": api_port,
                "web_port": web_port,
                "db_path": str(db_path),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    try:
        _wait_ready(f"http://127.0.0.1:{api_port}/api/ready", "API", timeout_s=60.0)
        _wait_ready(f"http://localhost:{web_port}/login", "Frontend", timeout_s=45.0)
    except Exception as exc:
        print(f"[iris] Startup failed: {exc}", file=sys.stderr)
        print("--- API log tail ---\n" + _tail(api_log), file=sys.stderr)
        print("--- Web log tail ---\n" + _tail(web_log), file=sys.stderr)
        cmd_down(args)
        return 1

    print("[iris] ACTIVE:")
    print(f"  Frontend : http://localhost:{web_port}")
    print(f"  API Docs : http://127.0.0.1:{api_port}/docs")
    print(f"  Database : {db_path}")
    print(f"  PIDs     : api={api_proc.pid}, web={web_proc.pid}")
    print("  Deactivate with: ./iris.ps1 down   (or python scripts/iris_ctl.py down)")
    return 0


def cmd_down(_args: argparse.Namespace) -> int:
    if not PID_FILE.exists():
        print("[iris] No active instance found (logs/.iris_pids.json missing).")
        return 0
    state = json.loads(PID_FILE.read_text(encoding="utf-8"))
    api_pid = int(state.get("api_pid", 0))
    web_pid = int(state.get("web_pid", 0))
    print(f"[iris] Deactivating (web_pid={web_pid}, api_pid={api_pid})...")
    _kill_tree(web_pid)
    _kill_tree(api_pid)
    PID_FILE.unlink(missing_ok=True)
    print("[iris] DEACTIVATED.")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    if not PID_FILE.exists():
        print("[iris] Status: INACTIVE")
        return 0
    state = json.loads(PID_FILE.read_text(encoding="utf-8"))
    api_pid = int(state.get("api_pid", 0))
    web_pid = int(state.get("web_pid", 0))
    api_port = int(state.get("api_port", 8000))
    web_port = int(state.get("web_port", 3000))
    api_up = _is_pid_alive(api_pid)
    web_up = _is_pid_alive(web_pid)
    api_http = _probe_http(f"http://127.0.0.1:{api_port}/api/ready")
    web_http = _probe_http(f"http://localhost:{web_port}/login")
    print(
        f"[iris] Status: {'ACTIVE' if (api_up and web_up) else 'DEGRADED'}\n"
        f"  API      : pid={api_pid} alive={api_up} ready_http={api_http} (:{api_port})\n"
        f"  Frontend : pid={web_pid} alive={web_up} login_http={web_http} (:{web_port})\n"
        f"  Started  : {state.get('started_at')}"
    )
    return 0 if (api_up and web_up) else 1


def cmd_restart(args: argparse.Namespace) -> int:
    cmd_down(args)
    return cmd_up(args)


def main() -> int:
    parser = argparse.ArgumentParser(description="IRIS single-command build/activate/deactivate controller.")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("build", "up", "start", "down", "stop", "status", "restart"):
        p = sub.add_parser(name)
        p.add_argument("--db", default=None, help="Path to SQLite audit database")
        p.add_argument("--api-port", type=int, default=8000)
        p.add_argument("--web-port", type=int, default=3000)
        p.add_argument("--password", default=None, help="Admin password (or set ADMIN_PASSWORD/DEMO_PASSWORD)")
        p.add_argument("--rebuild", action="store_true", help="Force Next.js production rebuild before starting")
        p.add_argument("--seed", action="store_true", help="Seed demo DB if missing during build")

    args = parser.parse_args()
    cmd = args.command
    if cmd == "build":
        return cmd_build(args)
    if cmd in ("up", "start"):
        return cmd_up(args)
    if cmd in ("down", "stop"):
        return cmd_down(args)
    if cmd == "status":
        return cmd_status(args)
    if cmd == "restart":
        return cmd_restart(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
