"""Environment-backed runtime settings for FAULTLINE."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    faultline_mode: str = "mock"  # "mock" | "live"
    database_url: str = "sqlite+aiosqlite:///./data/faultline.db"
    enable_dbos: bool = False

    faultline_signing_secret: str = "faultline-dev-only-secret-change-in-prod-32b"
    daily_budget_usd: float = 5.00
    per_run_budget_usd: float = 0.35
    max_live_runs_per_session_hour: int = 10
    max_concurrent_live_runs: int = 2
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    gemini_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    openrouter_api_key: str = ""

    primary_model: str = "gemini-2.5-flash"
    verifier_model: str = "claude-3-5-haiku-latest"
    compact_router_model: str = "gemini-2.5-flash-lite"

    adaption_api_key: str = ""
    adaption_base_url: str = "https://api.prod.adaptionlabs.ai/api/v1"
    otel_exporter_otlp_endpoint: str = ""
    allow_local_mcp_probe: bool = False

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith(("postgres://", "postgresql://", "postgresql+"))

    @property
    def has_live_provider_key(self) -> bool:
        return any(
            [
                self.gemini_api_key.strip(),
                self.openai_api_key.strip(),
                self.anthropic_api_key.strip(),
                self.openrouter_api_key.strip(),
            ]
        )

    @property
    def effective_mode(self) -> str:
        if self.faultline_mode.lower() == "live" and self.has_live_provider_key:
            return "live"
        return "mock"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
