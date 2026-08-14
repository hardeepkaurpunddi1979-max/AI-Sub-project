"""
Configuration module for the AI Phishing Detector.

This module handles all application configuration using environment variables
with sensible defaults for development.
"""

from pydantic_settings import BaseSettings
from typing import List, Optional
import os


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Application
    APP_ENV: str = "development"
    APP_NAME: str = "AI Phishing Detector"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = "sqlite:///./phishing_detector.db"

    # Security
    SECRET_KEY: str = "your-secret-key-change-in-production"
    RATE_LIMIT_PER_MINUTE: int = 60

    # Content Storage
    STORE_RAW_CONTENT: bool = False

    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Logging
    LOG_LEVEL: str = "INFO"

    # ML Model Paths
    MODEL_PATH: str = "./models/phishing_model.pkl"
    VECTORIZER_PATH: str = "./models/tfidf_vectorizer.pkl"

    # Scoring Weights (must sum to 1.0)
    URL_WEIGHT: float = 0.30
    TEXT_WEIGHT: float = 0.30
    ML_WEIGHT: float = 0.25
    SENDER_WEIGHT: float = 0.15

    # LLM Configuration (Optional)
    LLM_PROVIDER: Optional[str] = None
    LLM_API_KEY: Optional[str] = None

    # Input Limits
    MAX_CONTENT_LENGTH: int = 50000  # 50KB max content
    MAX_URLS_PER_REQUEST: int = 10

    class Config:
        """Pydantic configuration."""

        env_file = ".env"
        case_sensitive = True


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """Get the global settings instance."""
    return settings
