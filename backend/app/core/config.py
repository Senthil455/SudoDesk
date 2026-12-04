from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-based application configuration.

    Every security-sensitive value can be overridden from the environment. The
    defaults are safe for local development only; production deployments must
    provide their own secrets (see .env.example).
    """

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SudoDesk"
    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False
    version: str = "1.0.0"
    api_prefix: str = "/api/v1"
    secret_key: str = ""
    allowed_origins: str = "http://localhost:5173,http://localhost:8080"
    secure_cookies: bool = False
    session_cookie_name: str = "sudodesk_session"
    session_ttl_hours: int = 168
    csrf_header_name: str = "X-CSRF-Token"

    database_url: str = "sqlite+aiosqlite:///./data/sudodesk.db"
    auto_create_db: bool = False
    seed_registry_on_startup: bool = True
    seed_demo_data: bool = False

    redis_url: str = "redis://localhost:6379/0"
    execution_mode: Literal["local", "inline", "celery"] = "local"
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"
    job_default_timeout_seconds: int = 300
    max_job_output_kb: int = 512
    max_concurrent_jobs_per_user: int = 2
    worker_heartbeat_stale_seconds: int = 45

    data_dir: Path = Path("data")
    upload_dir: Path = Path("data/uploads")
    report_dir: Path = Path("data/reports")
    terminal_workspace_dir: Path = Path("data/terminal")
    max_upload_mb: int = 25
    upload_retention_hours: int = 24

    terminal_enabled: bool = True
    terminal_gateway_url: str = ""
    terminal_gateway_secret: str = ""
    terminal_gateway_health_url: str = ""
    terminal_gateway_health_port: int = Field(default=8082, ge=1, le=65535)
    terminal_idle_timeout_minutes: int = 30
    terminal_session_ttl_minutes: int = 120

    # Optional CyberChef-compatible service (POST /bake). When empty, the
    # CyberChef tool is reported as unavailable instead of failing at run time.
    cyberchef_url: str = ""

    authorized_targets: str = "localhost,127.0.0.1,::1"
    allow_registration: bool = True
    login_max_attempts: int = 5
    login_lockout_minutes: int = 15
    rate_limit_per_minute: int = 60
    trust_proxy_headers: bool = False

    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""
    bootstrap_admin_name: str = "SudoDesk Administrator"

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "no-reply@sudodesk.local"
    smtp_starttls: bool = True
    expose_reset_token_in_dev: bool = False
    frontend_url: str = "http://localhost:5173"

    @field_validator("secret_key", mode="after")
    @classmethod
    def _generate_dev_secret(cls, value: str, info) -> str:
        # Ephemeral secret for local development; production must provide one.
        if value.strip():
            return value
        if info.data.get("environment") == "production":
            raise ValueError("SECRET_KEY must be set to a non-empty value in production")
        return secrets.token_urlsafe(48)

    @field_validator("terminal_gateway_secret", mode="after")
    @classmethod
    def _derive_gateway_secret(cls, value: str, info) -> str:
        if value:
            return value
        secret = info.data.get("secret_key", "")
        return secret

    @property
    def origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def terminal_gateway_health_endpoint(self) -> str:
        """HTTP health endpoint for the WebSocket gateway.

        The gateway serves WebSocket traffic and health checks on separate
        ports. Prefer an explicit URL, otherwise derive the health port from
        the configured WebSocket URL.
        """
        if self.terminal_gateway_health_url:
            return self.terminal_gateway_health_url
        if not self.terminal_gateway_url:
            return ""
        parts = urlsplit(self.terminal_gateway_url)
        host = parts.hostname or ""
        if not host:
            return ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        scheme = "https" if parts.scheme in {"wss", "https"} else "http"
        netloc = f"{host}:{self.terminal_gateway_health_port}"
        return urlunsplit((scheme, netloc, "/health", "", ""))

    @property
    def authorized_target_list(self) -> list[str]:
        return [t.strip().lower() for t in self.authorized_targets.split(",") if t.strip()]

    @property
    def is_dev(self) -> bool:
        return self.environment in {"development", "test"}

    @property
    def cookie_secure(self) -> bool:
        return self.secure_cookies

    def ensure_directories(self) -> None:
        for path in (
            self.data_dir,
            self.upload_dir,
            self.report_dir,
            self.terminal_workspace_dir,
        ):
            Path(path).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
