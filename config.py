"""
Configuration — all settings come from environment variables.
Copy .env.example → .env and fill in your values.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # ── Upstream LLM ─────────────────────────────────────────────────────────
    upstream_url: str = "https://api.openai.com/v1/chat/completions"
    # For Anthropic: https://api.anthropic.com/v1/messages
    # For Ollama:    http://localhost:11434/v1/chat/completions

    # ── Redis ─────────────────────────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"

    # ── Thresholds ────────────────────────────────────────────────────────────
    block_threshold: float = 0.85   # score > this → hard block
    mask_threshold:  float = 0.50   # score >= this → aggressive mask

    # ── Presidio ─────────────────────────────────────────────────────────────
    pii_score_threshold: float = 0.6   # minimum entity confidence to redact

    # ── Server ───────────────────────────────────────────────────────────────
    host: str = "0.0.0.0"
    port: int = 8000
    log_level: str = "info"


settings = Settings()
