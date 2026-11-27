"""Settings read from environment variables."""
import os
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    llm_provider: str = "offline"
    openai_api_key: str = ""
    openai_model: str = ""
    azure_endpoint: str = ""
    azure_api_key: str = ""
    azure_deployment: str = ""
    azure_api_version: str = "2024-10-21"
    database_path: str = "sentinelai.db"
    api_key: str = ""
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1")
    check_dependencies: bool = True

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if env is None else env
        hosts = env.get("SENTINEL_ALLOWED_HOSTS", "localhost,127.0.0.1")
        return cls(
            llm_provider=env.get("SENTINEL_LLM", "offline").strip().lower(),
            openai_api_key=env.get("OPENAI_API_KEY", ""),
            openai_model=env.get("OPENAI_MODEL", ""),
            azure_endpoint=env.get("AZURE_OPENAI_ENDPOINT", ""),
            azure_api_key=env.get("AZURE_OPENAI_API_KEY", ""),
            azure_deployment=env.get("AZURE_OPENAI_DEPLOYMENT", ""),
            azure_api_version=env.get("AZURE_OPENAI_API_VERSION", "2024-10-21"),
            database_path=env.get("SENTINEL_DB", "sentinelai.db"),
            api_key=env.get("SENTINEL_API_KEY", ""),
            allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
            check_dependencies=env.get("SENTINEL_CHECK_DEPENDENCIES", "1") != "0",
        )
