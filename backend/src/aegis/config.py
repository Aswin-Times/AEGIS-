from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AEGIS_", env_file=".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"

    # Runtime connection. Must be the aegis_app role, never the owner or a superuser.
    database_url: str

    jwt_private_key_path: Path
    jwt_issuer: str = "aegis"
    jwt_audience: str = "aegis-api"
    access_token_ttl_seconds: int = 900

    approval_ttl_seconds: int = 86_400
    max_body_bytes: int = 65_536
    failure_events_per_minute: int = 60
    login_account_per_minute: int = Field(default=10, ge=1, le=1_000_000)
    login_source_per_minute: int = Field(default=120, ge=1, le=1_000_000)

    correlation_worker_enabled: bool = True
    correlation_poll_seconds: float = 2.0

    governance_worker_enabled: bool = True
    governance_review_poll_seconds: float = 60.0

    # Optional. Investigations are complete without a provider.
    llm_provider: Literal["none", "anthropic"] = "none"
    llm_model: str = "claude-opus-5-5"
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: float = 20.0
