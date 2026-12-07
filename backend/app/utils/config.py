import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

BACKEND_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_ROOT / ".env")


class Settings:
    """Application settings loaded strictly from environment variables."""

    def __init__(self) -> None:
        self.app_name: str = "SentinelScope API"
        self.app_version: str = "1.0.0"
        self.mongodb_uri: str = os.getenv("MONGODB_URI", "").strip()
        self.database_name: str = (
            os.getenv("DATABASE_NAME", "sentinelscope_db").strip()
            or "sentinelscope_db"
        )
        self.jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "").strip()
        self.jwt_algorithm: str = (
            os.getenv("JWT_ALGORITHM", "HS256").strip() or "HS256"
        )
        self.access_token_expire_minutes: int = int(
            os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
        )
        self.refresh_token_expire_days: int = int(
            os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7")
        )
        self.cookie_secure: bool = (
            os.getenv("COOKIE_SECURE", "false").strip().lower() == "true"
        )
        self.gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
        self.gemini_model: str = (
            os.getenv("GEMINI_MODEL", "gemini-2.0-flash").strip()
            or "gemini-2.0-flash"
        )
        self.groq_api_key: str = os.getenv("GROQ_API_KEY", "").strip() or (
            self.gemini_api_key
            if self.gemini_api_key.startswith("gsk_")
            else ""
        )
        self.groq_model: str = (
            os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile").strip()
            or "llama-3.3-70b-versatile"
        )
        self.ai_rate_limit_per_minute: int = max(
            1, int(os.getenv("AI_RATE_LIMIT_PER_MINUTE", "20"))
        )
        raw_reports_dir = os.getenv(
            "REPORTS_STORAGE_DIR", "storage/reports"
        ).strip()
        reports_path = Path(raw_reports_dir)
        self.reports_storage_dir: Path = (
            reports_path
            if reports_path.is_absolute()
            else (BACKEND_ROOT / reports_path).resolve()
        )
        self.nvd_api_key: str = os.getenv("NVD_API_KEY", "").strip()
        self.amass_bin: str = os.getenv("AMASS_BIN", "amass").strip() or "amass"
        self.nmap_bin: str = os.getenv("NMAP_BIN", "nmap").strip() or "nmap"
        self.nuclei_bin: str = os.getenv("NUCLEI_BIN", "nuclei").strip() or "nuclei"
        self.scan_max_concurrency: int = max(
            1, int(os.getenv("SCAN_MAX_CONCURRENCY", "2"))
        )
        self.discovery_timeout_seconds: int = int(
            os.getenv("DISCOVERY_TIMEOUT_SECONDS", "180")
        )
        self.nmap_timeout_seconds: int = int(
            os.getenv("NMAP_TIMEOUT_SECONDS", "180")
        )
        self.nuclei_timeout_seconds: int = int(
            os.getenv("NUCLEI_TIMEOUT_SECONDS", "240")
        )

        raw_origins = os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        )
        self.cors_origins: list[str] = [
            origin.strip() for origin in raw_origins.split(",") if origin.strip()
        ]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
