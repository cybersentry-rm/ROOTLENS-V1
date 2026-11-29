import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_data_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA", Path.home()))
    return base / "RootLens"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    frontend_origins: list[str] = ["http://127.0.0.1:5173", "http://localhost:5173"]
    data_dir: Path = Field(default_factory=_default_data_dir)
    max_upload_size_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    max_upload_files: int = Field(default=10, gt=0)
    max_request_size_bytes: int = Field(default=25 * 1024 * 1024, gt=0)
    session_ttl_seconds: int = Field(default=7 * 24 * 60 * 60, gt=0)


@lru_cache
def get_settings() -> Settings:
    return Settings()
