"""Application configuration using Pydantic Settings."""

from typing import List
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Application
    app_name: str = "Forensight-AI"
    app_version: str = "1.0.0"
    debug: bool = True

    # API
    api_v1_str: str = "/api/v1"
    cors_origins: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Security
    secret_key: str = "change-me-in-production"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30

    # Evidence storage
    evidence_dir: str = "../evidence"
    reports_dir: str = "../reports"

    # ML model storage
    models_dir: str = "../../ml-models/models"

    # Database connection defaults
    default_db_timeout: int = 30

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()