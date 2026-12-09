"""Application settings for the Cyber Defense Control Plane API."""

from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent

KNOWN_DEFAULT_PASSWORDS = frozenset({
    "admin",
    "password",
    "changeme",
    "123456",
    "12345678",
    "admin123",
    "password123",
    "default",
    "secret",
    "root",
})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    db_path: str = str(PROJECT_ROOT / "logs" / "audit.db")
    models_dir: str = str(PROJECT_ROOT / "models")
    gui_origin: str = "http://localhost:5173"

    admin_username: str = "admin"
    admin_password: Optional[str] = None
    jwt_secret: Optional[str] = None
    jwt_algorithm: str = "HS256"
    jwt_expire_hours: int = 8
    cookie_name: str = "access_token"
    cookie_secure: bool = False

    event_queue_maxsize: int = 16
    sse_client_queue_maxsize: int = 64
    challenge_rate_limit_per_min: int = 10


def validate_startup_security(settings: Settings) -> None:
    """Refuses startup if ADMIN_PASSWORD or JWT_SECRET is missing or a known default."""
    pw = (settings.admin_password or "").strip()
    if not pw:
        raise RuntimeError(
            "Refusing to start: ADMIN_PASSWORD environment variable is unset or empty."
        )
    if pw.lower() in KNOWN_DEFAULT_PASSWORDS:
        raise RuntimeError(
            "Refusing to start: ADMIN_PASSWORD is a known default password. Set a strong password."
        )
    secret = (settings.jwt_secret or "").strip()
    if not secret:
        raise RuntimeError(
            "Refusing to start: JWT_SECRET environment variable is unset or empty."
        )
