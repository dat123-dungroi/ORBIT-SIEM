import os
from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

NOVA_BASE_DIR = os.environ.get("NOVA_BASE_DIR", str(Path(__file__).resolve().parent.parent))
_DEFAULT_ENV = (
    os.path.join(NOVA_BASE_DIR, ".env")
    if os.path.exists(os.path.join(NOVA_BASE_DIR, ".env"))
    else os.path.join(NOVA_BASE_DIR, "secrets", "nova.env")
)


class Settings(BaseSettings):
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_fallback_model: str = "gemini-3.8-flash"

    nova_host: str = "127.0.0.1"
    nova_port: int = 8001

    soc_backend_url: str = "http://127.0.0.1:8000"
    soc_readonly_key: str = ""

    es_url: str = "https://localhost:9200"
    es_user: str = "elastic"
    es_pass: str = ""
    es_ca_cert: str = ""

    max_concurrent_ai_tasks: int = 2
    max_tool_rounds: int = 5
    gemini_timeout_seconds: int = 30
    tool_timeout_seconds: int = 10
    max_prompt_length: int = 2000
    max_tool_output_chars: int = 12000

    audit_log_path: str = os.path.join(NOVA_BASE_DIR, "logs", "audit.log")
    conversation_db_path: str = os.path.join(NOVA_BASE_DIR, "data", "conversations.db")

    model_config = SettingsConfigDict(
        env_file=_DEFAULT_ENV,
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
