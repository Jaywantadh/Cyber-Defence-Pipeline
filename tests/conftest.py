"""Pytest plugin & fixtures for recording TestClient OpenAPI route coverage."""

from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import sys
from typing import Dict, Tuple

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

ROUTE_HITS: Counter[Tuple[str, str]] = Counter()
_ORIG_REQUEST = TestClient.request
_ORIG_STREAM = TestClient.stream


def _match_route_template(app, method: str, url_path: str) -> str:
    clean_path = url_path.split("?", 1)[0]
    scope = {
        "type": "http",
        "method": method.upper(),
        "path": clean_path,
        "headers": [],
    }
    for route in getattr(app, "routes", []):
        if isinstance(route, APIRoute) and method.upper() in route.methods:
            match, _ = route.matches(scope)
            if match.name == "FULL":
                return route.path
    return clean_path


def _tracked_request(self: TestClient, method: str, url: str, *args, **kwargs):
    resp = _ORIG_REQUEST(self, method, url, *args, **kwargs)
    try:
        tpl = _match_route_template(self.app, method, str(url))
        ROUTE_HITS[(method.upper(), tpl)] += 1
    except Exception:
        pass
    return resp


@contextmanager
def _tracked_stream(self: TestClient, method: str, url: str, *args, **kwargs):
    try:
        tpl = _match_route_template(self.app, method, str(url))
        ROUTE_HITS[(method.upper(), tpl)] += 1
    except Exception:
        pass
    with _ORIG_STREAM(self, method, url, *args, **kwargs) as resp:
        yield resp


TestClient.request = _tracked_request  # type: ignore[method-assign]
TestClient.stream = _tracked_stream  # type: ignore[method-assign]


def write_route_coverage_report() -> Dict[Tuple[str, str], int]:
    from api.export_openapi import build_openapi_json

    spec = json.loads(build_openapi_json())
    lines = [
        "# API Route Test Coverage Report",
        "",
        "| Method | Route Template | TestClient Hits | Status |",
        "| :--- | :--- | :---: | :---: |",
    ]
    all_routes: Dict[Tuple[str, str], int] = {}
    for path_tpl, methods in sorted(spec["paths"].items()):
        for m in sorted(methods.keys()):
            key = (m.upper(), path_tpl)
            hits = int(ROUTE_HITS.get(key, 0))
            all_routes[key] = hits
            status = "COVERED" if hits > 0 else "UNCOVERED"
            lines.append(f"| `{key[0]}` | `{key[1]}` | {hits} | {status} |")

    out_path = PROJECT_ROOT / "docs" / "ROUTE_COVERAGE.md"
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    uncovered = [f"{m} {p}" for (m, p), cnt in sorted(all_routes.items()) if cnt == 0]
    json_path = PROJECT_ROOT / "docs" / "ROUTE_COVERAGE.json"
    json_path.write_text(
        json.dumps(
            {
                "total": len(all_routes),
                "covered": len(all_routes) - len(uncovered),
                "uncovered": uncovered,
                "routes": {f"{m} {p}": cnt for (m, p), cnt in sorted(all_routes.items())},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return all_routes


def pytest_sessionfinish(session, exitstatus):
    markexpr = (session.config.getoption("-m") or "").strip()
    if session.config.getoption("-k") or (markexpr and markexpr != "not slow"):
        return
    try:
        write_route_coverage_report()
    except Exception:
        pass
