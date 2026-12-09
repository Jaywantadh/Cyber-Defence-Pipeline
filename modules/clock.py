"""Clock helper for deterministic or backdated timestamps in tests and demo seeding."""

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, Iterator, Optional

_now_fn: Optional[Callable[[], datetime]] = None


def utc_now() -> datetime:
    """Return current UTC datetime (or overridden clock datetime)."""
    if _now_fn is not None:
        dt = _now_fn()
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


@contextmanager
def override_clock(fn: Callable[[], datetime]) -> Iterator[None]:
    """Temporarily override utc_now() / utc_now_iso() within a context."""
    global _now_fn
    prev = _now_fn
    _now_fn = fn
    try:
        yield
    finally:
        _now_fn = prev
