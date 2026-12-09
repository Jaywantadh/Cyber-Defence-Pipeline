"""Authentication, RBAC, Login Throttling, and CSRF Header Checks (Phase 2B)."""

from datetime import datetime, timedelta, timezone
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, HTTPException, Request
import jwt

from api.settings import Settings
from modules.audit_log import get_connection

VALID_ROLES = frozenset({"VIEWER", "ANALYST", "ADMIN"})
THROTTLE_WINDOW_SECONDS = 600.0  # 10 minutes
THROTTLE_MAX_FAILURES = 5

_ph = PasswordHasher()
_throttle_lock = threading.Lock()
_login_failures: Dict[Tuple[str, str], List[float]] = {}


class ApiError(Exception):
    """Structured API error rendered as {'error': {'code', 'message', 'details'}}."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Optional[Any] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details


def ensure_users_table(conn: sqlite3.Connection) -> None:
    """Creates the `users` table if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('VIEWER','ANALYST','ADMIN')),
            created_at TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0
        )
        """
    )


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_ph.verify(password_hash, password))
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def seed_admin_user(db_path: str, username: str, password: str) -> None:
    """Seeds the initial ADMIN user from env if not already present."""
    now_utc = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        ensure_users_table(conn)
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cur.fetchone() is None:
            cur.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at, disabled)
                VALUES (?, ?, 'ADMIN', ?, 0)
                """,
                (username, hash_password(password), now_utc),
            )
            conn.commit()


def reset_login_throttle() -> None:
    """Clears in-memory login failure throttle state (for tests)."""
    with _throttle_lock:
        _login_failures.clear()


def _prune_failures(key: Tuple[str, str], now_mono: float) -> List[float]:
    cutoff = now_mono - THROTTLE_WINDOW_SECONDS
    entries = [t for t in _login_failures.get(key, []) if t >= cutoff]
    if entries:
        _login_failures[key] = entries
    else:
        _login_failures.pop(key, None)
    return entries


def check_login_throttle(ip: str, username: str) -> None:
    key = (ip or "unknown", username)
    now_mono = time.monotonic()
    with _throttle_lock:
        entries = _prune_failures(key, now_mono)
        if len(entries) >= THROTTLE_MAX_FAILURES:
            raise ApiError(
                429,
                "LOGIN_THROTTLED",
                "Too many failed login attempts. Try again later.",
                details={"retry_window_seconds": int(THROTTLE_WINDOW_SECONDS)},
            )


def record_login_failure(ip: str, username: str) -> None:
    key = (ip or "unknown", username)
    now_mono = time.monotonic()
    with _throttle_lock:
        entries = _prune_failures(key, now_mono)
        entries.append(now_mono)
        _login_failures[key] = entries


def clear_login_failures(ip: str, username: str) -> None:
    key = (ip or "unknown", username)
    with _throttle_lock:
        _login_failures.pop(key, None)


def create_access_token(user: Dict[str, Any], settings: Settings) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user["username"],
        "uid": int(user["id"]),
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=settings.jwt_expire_hours)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str, settings: Settings) -> Dict[str, Any]:
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


def authenticate_user(db_path: str, username: str, password: str) -> Optional[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_users_table(conn)
        row = conn.execute(
            "SELECT id, username, password_hash, role, created_at, disabled FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        if int(row["disabled"]) != 0:
            return None
        if not verify_password(row["password_hash"], password):
            return None
        return {
            "id": int(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "created_at": row["created_at"],
            "disabled": bool(row["disabled"]),
        }


def get_user_by_username(db_path: str, username: str) -> Optional[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        conn.row_factory = sqlite3.Row
        ensure_users_table(conn)
        row = conn.execute(
            "SELECT id, username, role, created_at, disabled FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": int(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "created_at": row["created_at"],
            "disabled": bool(row["disabled"]),
        }


def require_csrf_header(request: Request) -> None:
    """Requires `X-Requested-With: cockpit` on mutating endpoints."""
    if request.headers.get("X-Requested-With") != "cockpit":
        raise ApiError(
            403,
            "CSRF_HEADER_REQUIRED",
            "Missing or invalid X-Requested-With header (expected 'cockpit').",
        )


def get_current_user(request: Request) -> Dict[str, Any]:
    settings: Settings = request.app.state.settings
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise ApiError(401, "UNAUTHENTICATED", "Authentication cookie missing.")
    try:
        payload = decode_access_token(token, settings)
    except jwt.ExpiredSignatureError as exc:
        raise ApiError(401, "TOKEN_EXPIRED", "Session token expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise ApiError(401, "INVALID_TOKEN", "Invalid session token.") from exc

    user = get_user_by_username(settings.db_path, str(payload.get("sub", "")))
    if user is None or user["disabled"]:
        raise ApiError(401, "USER_DISABLED_OR_MISSING", "User account is disabled or missing.")
    request.state.username = user["username"]
    return user


def require_viewer(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] not in VALID_ROLES:
        raise ApiError(403, "FORBIDDEN", "Insufficient permissions.")
    return user


def require_analyst(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] not in ("ANALYST", "ADMIN"):
        raise ApiError(403, "FORBIDDEN", "ANALYST or ADMIN role required.")
    return user


def require_admin(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] != "ADMIN":
        raise ApiError(403, "FORBIDDEN", "ADMIN role required.")
    return user
