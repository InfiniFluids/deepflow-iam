"""Typed runtime configuration loaded from environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings for deepflow-iam."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    postgres_uri: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/deepflow_iam"
    jwt_secret: str = "dev-insecure-jwt-secret-change-in-production"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    refresh_token_expire_days: int = 7

    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = "admin123456"
    bootstrap_admin_full_name: str = "System Administrator"

    turbine_data_api_url: str = "http://localhost:8202"

    cookie_access_name: str = "deepflow_access"
    cookie_refresh_name: str = "deepflow_refresh"
    cookie_secure: bool = False
    cookie_allowed_origins: str = ""


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
