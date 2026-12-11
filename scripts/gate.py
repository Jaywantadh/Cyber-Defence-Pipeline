"""Single-command verification gate for IRIS (Phase 3B)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = PROJECT_ROOT / "web"
RECEIPT_PATH = PROJECT_ROOT / "docs" / "GATE_RECEIPT.md"
ROUTE_COV_JSON = PROJECT_ROOT / "docs" / "ROUTE_COVERAGE.json"
AXE_SUMMARY_JSON = WEB_DIR / "e2e-artifacts" / "axe-summary.json"

LOGIN_BUDGET_KB = 150.0
HOME_BUDGET_KB = 250.0


def _run(
    cmd: List[str],
    cwd: Path = PROJECT_ROOT,
    extra_env: Optional[Dict[str, str]] = None,
    timeout: int = 600,
) -> Tuple[int, str, str]:
    env = os.environ.copy()
    env["DISABLE_LLM"] = "1"
    env["NOTIFICATIONS_DISABLED"] = "1"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        shell=(os.name == "nt" and cmd[0] in ("npm", "npx")),
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _git_meta() -> Tuple[str, str]:
    rc1, sha, _ = _run(["git", "rev-parse", "--short=7", "HEAD"])
    sha7 = sha.strip() if rc1 == 0 and sha.strip() else "unknown"
    rc2, st, _ = _run(["git", "status", "--porcelain"])
    tree = "clean" if rc2 == 0 and not st.strip() else "dirty"
    return sha7, tree


def _parse_pytest_counts(output: str) -> Dict[str, int]:
    counts = {"passed": 0, "failed": 0, "skipped": 0, "warnings": 0}
    for line in reversed(output.splitlines()):
        if any(k in line for k in ("passed", "failed", "skipped", "error")):
            for k in counts:
                m = re.search(rf"(\d+)\s+{k}", line)
                if m:
                    counts[k] = int(m.group(1))
            if sum(counts.values()) > 0:
                break
    return counts


def _parse_pytest_failures(output: str, limit: int = 10) -> List[str]:
    fails: List[str] = []
    for line in output.splitlines():
        if line.startswith("FAILED "):
            tid = line[7:].split(" - ", 1)[0].strip()
            fails.append(tid)
            if len(fails) >= limit:
                break
    return fails


def _check_openapi() -> Tuple[bool, str]:
    doc_path = PROJECT_ROOT / "docs" / "openapi.json"
    if not doc_path.exists():
        return False, "openapi: STALE (docs/openapi.json missing)"
    try:
        if str(PROJECT_ROOT) not in sys.path:
            sys.path.insert(0, str(PROJECT_ROOT))
        from api.export_openapi import build_openapi_json

        on_disk = json.loads(doc_path.read_text(encoding="utf-8-sig"))
        fresh = json.loads(build_openapi_json())
        if on_disk == fresh:
            return True, "openapi: fresh"
        return False, "openapi: STALE"
    except Exception:
        return False, "openapi: STALE (export error)"


def _check_routes() -> Tuple[bool, str]:
    if not ROUTE_COV_JSON.exists():
        return False, "routes: missing docs/ROUTE_COVERAGE.json"
    try:
        data = json.loads(ROUTE_COV_JSON.read_text(encoding="utf-8"))
        total = int(data.get("total", 0))
        covered = int(data.get("covered", 0))
        uncovered = data.get("uncovered", [])
        if total > 0 and covered == total and not uncovered:
            return True, f"routes: covered {covered}/{total}"
        unc_str = ", ".join(str(u) for u in uncovered[:5])
        return False, f"routes: covered {covered}/{total} (uncovered: {unc_str or 'unknown'})"
    except Exception:
        return False, "routes: unreadable docs/ROUTE_COVERAGE.json"


def _parse_size_kb(val_str: str, unit: str) -> float:
    v = float(val_str)
    u = unit.lower()
    if u == "b":
        return v / 1024.0
    if u == "mb":
        return v * 1024.0
    return v


def _parse_build_sizes(output: str) -> Tuple[Optional[float], Optional[float]]:
    login_kb: Optional[float] = None
    home_kb: Optional[float] = None
    for line in output.splitlines():
        m_home = re.search(r"[┌├└]\s*[○ƒ]\s+/\s+[\d.]+\s*[kM]?B\s+([\d.]+)\s*(kB|B|MB)", line)
        if m_home:
            home_kb = _parse_size_kb(m_home.group(1), m_home.group(2))
        m_login = re.search(r"[┌├└]\s*[○ƒ]\s+/login\s+[\d.]+\s*[kM]?B\s+([\d.]+)\s*(kB|B|MB)", line)
        if m_login:
            login_kb = _parse_size_kb(m_login.group(1), m_login.group(2))
    return login_kb, home_kb


def _parse_playwright_json(raw: str) -> Tuple[int, int, int, List[str]]:
    # Find JSON object in stdout
    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end <= start:
        return 0, 1, 0, ["Playwright JSON output missing"]
    data = json.loads(raw[start : end + 1])
    stats = data.get("stats", {})
    passed = int(stats.get("expected", 0))
    failed = int(stats.get("unexpected", 0))
    flaky = int(stats.get("flaky", 0))
    fail_titles: List[str] = []

    def _walk(suite: Dict[str, Any]) -> None:
        for spec in suite.get("specs", []):
            if not spec.get("ok", True):
                fail_titles.append(str(spec.get("title", "unknown")))
        for child in suite.get("suites", []):
            _walk(child)

    for s in data.get("suites", []):
        _walk(s)
    return passed, failed, flaky, fail_titles[:10]


def main() -> int:
    parser = argparse.ArgumentParser(description="IRIS Single-Command Verification Gate")
    parser.add_argument("--slow", action="store_true", help="Also run pytest -q -m slow")
    parser.add_argument("--skip-web", action="store_true", help="Skip web lint/typecheck/build/e2e/axe checks")
    args = parser.parse_args()

    ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sha7, tree = _git_meta()
    lines: List[str] = [f"GATE RECEIPT | {ts_utc} | git {sha7} | tree {tree}"]
    failures = 0

    # 1. Backend pytest -q
    rc_q, out_q, err_q = _run([sys.executable, "-m", "pytest", "-q"])
    c_q = _parse_pytest_counts(out_q + "\n" + err_q)
    f_q = _parse_pytest_failures(out_q + "\n" + err_q)
    backend_line = (
        f"- backend: pytest -q passed={c_q['passed']} failed={c_q['failed']} "
        f"skipped={c_q['skipped']} warnings={c_q['warnings']}"
    )
    if rc_q != 0 or c_q["failed"] > 0:
        failures += 1
        if f_q:
            backend_line += f" [{'; '.join(f_q)}]"
    if args.slow:
        rc_s, out_s, err_s = _run([sys.executable, "-m", "pytest", "-q", "-m", "slow"], timeout=900)
        c_s = _parse_pytest_counts(out_s + "\n" + err_s)
        f_s = _parse_pytest_failures(out_s + "\n" + err_s)
        backend_line += f" | slow passed={c_s['passed']} failed={c_s['failed']}"
        if rc_s != 0 or c_s["failed"] > 0:
            failures += 1
            if f_s:
                backend_line += f" [{'; '.join(f_s)}]"
    lines.append(backend_line)

    # 2. Routes
    routes_ok, routes_line = _check_routes()
    if not routes_ok:
        failures += 1
    lines.append(f"- {routes_line}")

    # 3. OpenAPI
    openapi_ok, openapi_line = _check_openapi()
    if not openapi_ok:
        failures += 1
    lines.append(f"- {openapi_line}")

    # 4. Web
    if args.skip_web:
        lines.append("- web: SKIPPED (--skip-web)")
    else:
        rc_lint, _, _ = _run(["npm", "run", "lint"], cwd=WEB_DIR)
        rc_tsc, _, _ = _run(["npm", "run", "typecheck"], cwd=WEB_DIR)
        rc_api, _, _ = _run(["npm", "run", "check:api"], cwd=WEB_DIR)
        rc_bld, out_bld, err_bld = _run(["npm", "run", "build"], cwd=WEB_DIR)

        if rc_lint != 0:
            failures += 1
        if rc_tsc != 0:
            failures += 1
        if rc_api != 0:
            failures += 1
        if rc_bld != 0:
            failures += 1

        login_kb, home_kb = _parse_build_sizes(out_bld + "\n" + err_bld)
        if login_kb is None or home_kb is None:
            size_str = "size: unparsed WARN"
        else:
            over = login_kb > LOGIN_BUDGET_KB or home_kb > HOME_BUDGET_KB
            if over:
                failures += 1
            size_str = (
                f"/login={login_kb:.1f}kB/{LOGIN_BUDGET_KB:.0f}kB "
                f"/={home_kb:.1f}kB/{HOME_BUDGET_KB:.0f}kB"
                + (" OVER_BUDGET" if over else "")
            )

        lines.append(
            f"- web-build: lint={'OK' if rc_lint == 0 else 'FAIL'} "
            f"typecheck={'OK' if rc_tsc == 0 else 'FAIL'} "
            f"check:api={'OK' if rc_api == 0 else 'FAIL'} "
            f"build={'OK' if rc_bld == 0 else 'FAIL'} ({size_str})"
        )

        # Playwright JSON reporter
        rc_e2e, out_e2e, _ = _run(
            ["npx", "playwright", "test", "--reporter=json"],
            cwd=WEB_DIR,
            timeout=300,
        )
        p_cnt, f_cnt, fl_cnt, f_titles = _parse_playwright_json(out_e2e)
        if rc_e2e != 0 or f_cnt > 0:
            failures += 1
        e2e_line = f"- web-e2e: passed={p_cnt} failed={f_cnt} flaky={fl_cnt}"
        if f_titles:
            e2e_line += f" [{'; '.join(f_titles)}]"
        lines.append(e2e_line)

        # Axe summary
        if not AXE_SUMMARY_JSON.exists():
            failures += 1
            lines.append("- web-axe: MISSING web/e2e-artifacts/axe-summary.json")
        else:
            try:
                axe_data = json.loads(AXE_SUMMARY_JSON.read_text(encoding="utf-8"))
                serious = int(axe_data.get("serious", 0))
                critical = int(axe_data.get("critical", 0))
                total_sc = serious + critical
                if total_sc > 0:
                    failures += 1
                lines.append(f"- web-axe: serious={serious} critical={critical} total={total_sc}")
            except Exception:
                failures += 1
                lines.append("- web-axe: UNREADABLE axe-summary.json")

    status = "GREEN" if failures == 0 else f"RED ({failures} failing)"
    lines.append(f"RESULT: {status}")

    receipt = "\n".join(lines[:30]) + "\n"
    RECEIPT_PATH.parent.mkdir(parents=True, exist_ok=True)
    RECEIPT_PATH.write_text(receipt, encoding="utf-8")
    print(receipt, end="")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
