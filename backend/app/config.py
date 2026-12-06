"""Application settings loaded from environment variables."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration for the Ephemeral Secure Share service."""

    app_name: str = "Ephemeral Secure Share"
    environment: str = "development"
    database_url: str = Field(
        default="postgresql://postgres:postgres@localhost:5432/ephemeral_share",
        description="PostgreSQL connection string.",
    )
    default_ttl_minutes: int = Field(default=15, ge=1, le=1440)
    max_ciphertext_length: int = Field(default=65536, ge=256, le=1048576)
    cleanup_interval_seconds: int = Field(default=60, ge=5, le=3600)
    create_rate_limit: int = Field(default=20, ge=1, le=1000)
    reveal_rate_limit: int = Field(default=30, ge=1, le=1000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    trust_proxy_headers: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
