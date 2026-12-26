from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    APP_NAME: str = "Adaptive Ransomware Detection System"
    APP_VERSION: str = "0.1.0"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    HOST: str = "127.0.0.1"
    PORT: int = 8000

    DATABASE_URL: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'ransomware_detection.db').as_posix()}"
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    LOG_LEVEL: str = "INFO"
    LOG_FILE: str = str(PROJECT_ROOT / "logs" / "backend.log")

    MONITORING_SANDBOX_DIR: str = str(PROJECT_ROOT / "data" / "samples" / "sandbox")
    CONTAINMENT_MODE: str = "simulation"

    MODELS_DIR: str = str(PROJECT_ROOT / "models")
    AUTO_ANALYZE_ENABLED: bool = True
    DETECTION_WINDOW_SECONDS: int = 30
    DETECTION_MIN_EVENTS: int = 3

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
