from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    github_token: str = ""
    openrouter_api_key: str = ""
    openrouter_model: str = "anthropic/claude-sonnet-4.5"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    openrouter_app_url: str = "http://localhost:3000"
    openrouter_app_name: str = "AI GitHub Security Reviewer"
    # How many files the model reads per scan, riskiest first. 0 = no limit.
    # Every file is pattern-scanned regardless of this number.
    max_ai_files: int = 100
    # Per-file prompt budget. Larger files are sent as excerpts around hits.
    max_file_bytes: int = 80_000
    ai_concurrency: int = 6
    # Limits on how much of a repository is pulled into memory.
    max_archive_mb: int = 250
    max_repo_mb: int = 600
    max_repo_files: int = 40_000
    allowed_origins: str = "http://localhost:3000"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
