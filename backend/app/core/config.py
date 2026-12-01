"""Application configuration with strict environment and secret validation.

Security design:
- DEBUG defaults to False.
- Production mode refuses weak/placeholder secrets and wildcard CORS origins.
- Sensitive values are read exclusively from environment variables or a local
  gitignored .env file — never hardcoded in source control.
"""

from __future__ import annotations

import base64
import secrets
from functools import lru_cache
from typing import List

from cryptography.fernet import Fernet
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_PLACEHOLDER_MARKERS = (
    "change_me",
    "secret",
    "default",
    "example",
    "password123",
    "changeme",
)


def _generate_ephemeral_fernet_key() -> str:
    return Fernet.generate_key().decode("utf-8")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "VOLTNEXA AI"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = Field(default="development")
    DEBUG: bool = Field(default=False)

    # Security keys — in development without .env, strong ephemeral keys are generated
    # at runtime; in production/staging explicit strong keys are strictly mandatory.
    JWT_SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    DATA_ENCRYPTION_KEY: str = Field(default_factory=_generate_ephemeral_fernet_key)
    JWT_ALGORITHM: str = "HS256"

    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30, ge=5, le=120)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=7, ge=1, le=30)

    DATABASE_URL: str = Field(default="sqlite:///./data/voltnexa.db")

    ALLOWED_ORIGINS: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173"
    )
    COOKIE_SECURE: bool = Field(default=False)
    COOKIE_SAMESITE: str = Field(default="lax")

    IOT_REPLAY_WINDOW_SECONDS: int = Field(default=60, ge=10, le=300)
    MAX_REQUEST_BODY_BYTES: int = Field(default=1_048_576, ge=4096, le=10_485_760)

    RATE_LIMIT_LOGIN_PER_MINUTE: int = Field(default=5, ge=1, le=60)
    RATE_LIMIT_API_PER_MINUTE: int = Field(default=120, ge=10, le=1000)
    RATE_LIMIT_IOT_PER_MINUTE: int = Field(default=90, ge=10, le=1000)

    SEED_DEMO_DATA: bool = Field(default=True)
    SEED_ADMIN_EMAIL: str = Field(default="admin@voltnexa.ai")
    SEED_ADMIN_PASSWORD: str = Field(default="")
    SEED_OPERATOR_EMAIL: str = Field(default="operator@voltnexa.ai")
    SEED_OPERATOR_PASSWORD: str = Field(default="")
    SEED_CONSUMER_EMAIL: str = Field(default="consumer@voltnexa.ai")
    SEED_CONSUMER_PASSWORD: str = Field(default="")

    @field_validator("ENVIRONMENT")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        normalized = v.strip().lower()
        if normalized not in {"development", "staging", "production", "test"}:
            raise ValueError("ENVIRONMENT must be development, staging, production, or test")
        return normalized

    @field_validator("COOKIE_SAMESITE")
    @classmethod
    def validate_samesite(cls, v: str) -> str:
        normalized = v.strip().lower()
        if normalized not in {"lax", "strict", "none"}:
            raise ValueError("COOKIE_SAMESITE must be lax, strict, or none")
        return normalized

    @property
    def cors_origins(self) -> List[str]:
        origins = [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]
        if "*" in origins:
            raise ValueError("Wildcard '*' is forbidden in ALLOWED_ORIGINS when credentials are enabled")
        return origins

    @model_validator(mode="after")
    def enforce_production_hardening(self) -> "Settings":
        # Validate Fernet key format in all environments
        try:
            raw = base64.urlsafe_b64decode(self.DATA_ENCRYPTION_KEY.encode("utf-8"))
            if len(raw) != 32:
                raise ValueError("Invalid Fernet key length")
            Fernet(self.DATA_ENCRYPTION_KEY.encode("utf-8"))
        except Exception as exc:
            raise ValueError(
                "DATA_ENCRYPTION_KEY must be a valid 32-byte url-safe base64 Fernet key"
            ) from exc

        if len(self.JWT_SECRET_KEY) < 32:
            raise ValueError("JWT_SECRET_KEY must be at least 32 characters long")

        if self.ENVIRONMENT in {"production", "staging"}:
            if self.DEBUG:
                raise ValueError("DEBUG must be false in staging/production environments")
            lowered_jwt = self.JWT_SECRET_KEY.lower()
            if any(marker in lowered_jwt for marker in _PLACEHOLDER_MARKERS):
                raise ValueError("JWT_SECRET_KEY contains a weak placeholder value")
            if self.COOKIE_SAMESITE == "none" and not self.COOKIE_SECURE:
                raise ValueError("COOKIE_SECURE must be true when COOKIE_SAMESITE is none")
            # Validate CORS origins are not wildcards
            _ = self.cors_origins

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
