from __future__ import annotations

import os
import secrets
from typing import Annotated

import dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _p(path: str) -> str:
    return path if os.path.isabs(path) else os.path.join(ROOT, path)


def _split_csv(value) -> list[str]:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _should_load_dotenv() -> str | None:
    # Respect evaluation/benchmark.py monkeypatching dotenv.load_dotenv to disable .env loading
    if os.getenv("AEGIS_SKIP_DOTENV") == "1" or getattr(dotenv.load_dotenv, "__name__", "") == "<lambda>":
        return None
    return os.path.join(ROOT, ".env")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_should_load_dotenv(),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # --- environment ---
    ENVIRONMENT: str = "development"  # development | test | staging | production
    AUTH_REQUIRED: bool | None = None
    AUTO_CREATE_TABLES: bool | None = None

    # --- upstream LLM ---
    UPSTREAM_BASE_URL: str = "https://api.groq.com/openai/v1"
    UPSTREAM_API_KEY: str = ""
    DEFAULT_MODEL: str = "llama-3.1-8b-instant"
    MOCK_UPSTREAM: bool = False

    # --- storage / cache ---
    DB_PATH: str = "aegis.db"
    DATABASE_URL: str = ""
    REDIS_URL: str = ""

    # --- JWT / human & machine auth ---
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TTL_SEC: int = 900
    JWT_REFRESH_TTL_SEC: int = 604800
    GATEWAY_API_KEY: str = ""
    ADMIN_API_KEY: str = ""
    CORS_ORIGINS: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["http://localhost:5173"])

    # --- detection ---
    BLOCK_THRESHOLD: float = 0.7
    USE_ML: bool = True
    MODEL_PATH: str = "models/injection_clf.joblib"

    # --- risk / policy ---
    RISK_WINDOW_SEC: int = 900
    THROTTLE_RISK: float = 0.9
    RATE_LIMIT_PER_MIN: int = 10
    POLICY_PATH: str = "policies/default.json"
    OUTPUT_REDACT_KINDS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["AADHAAR", "PAN", "CREDIT_CARD", "EMAIL", "PHONE_IN", "UPI_ID"]
    )

    # --- anomaly + agent ---
    ANOMALY_WINDOW_SEC: int = 600
    ANOMALY_INTERVAL_SEC: int = 0
    AUTO_INVESTIGATE: bool = True
    AGENT_USE_LLM: bool = False
    AGENT_MODEL: str = ""

    # --- SIEM integration (Wazuh etc.) ---
    SIEM_INCIDENT_THRESHOLD: float = 0.6
    SIEM_DEDUPE_SEC: int = 300
    SIEM_INGEST_KEY: str = ""
    SIEM_MAX_BATCH: int = 100
    SIEM_MAX_BODY_BYTES: int = 524288
    SIEM_ENRICHMENT_PROVIDERS: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["mock"])
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    TI_CACHE_TTL_SEC: int = 86400

    @field_validator("UPSTREAM_BASE_URL", mode="before")
    @classmethod
    def _strip_base_url(cls, v):
        return str(v or "https://api.groq.com/openai/v1").rstrip("/")

    @field_validator("CORS_ORIGINS", "OUTPUT_REDACT_KINDS", "SIEM_ENRICHMENT_PROVIDERS", mode="before")
    @classmethod
    def _parse_csv_list(cls, v):
        return _split_csv(v)


def _sqlite_url(path: str) -> str:
    resolved = _p(path)
    return f"sqlite:///{resolved}"


settings = Settings()

# --- module-level attributes for full backward compatibility ---
ENVIRONMENT = settings.ENVIRONMENT.lower()
AUTH_REQUIRED = settings.AUTH_REQUIRED
AUTO_CREATE_TABLES = settings.AUTO_CREATE_TABLES

UPSTREAM_BASE_URL = settings.UPSTREAM_BASE_URL
UPSTREAM_API_KEY = settings.UPSTREAM_API_KEY
DEFAULT_MODEL = settings.DEFAULT_MODEL
MOCK_UPSTREAM = settings.MOCK_UPSTREAM

DB_PATH = _p(settings.DB_PATH)
_INITIAL_DB_PATH = DB_PATH
DATABASE_URL = settings.DATABASE_URL or _sqlite_url(DB_PATH)
_INITIAL_DATABASE_URL = DATABASE_URL
REDIS_URL = settings.REDIS_URL.strip()

# Ephemeral dev-only secret if JWT_SECRET_KEY is not configured outside production
_EPHEMERAL_DEV_JWT_SECRET = secrets.token_urlsafe(32)
JWT_SECRET_KEY = settings.JWT_SECRET_KEY
JWT_ALGORITHM = settings.JWT_ALGORITHM
JWT_ACCESS_TTL_SEC = settings.JWT_ACCESS_TTL_SEC
JWT_REFRESH_TTL_SEC = settings.JWT_REFRESH_TTL_SEC

GATEWAY_API_KEY = settings.GATEWAY_API_KEY
ADMIN_API_KEY = settings.ADMIN_API_KEY
CORS_ORIGINS = list(settings.CORS_ORIGINS)

BLOCK_THRESHOLD = settings.BLOCK_THRESHOLD
USE_ML = settings.USE_ML
MODEL_PATH = _p(settings.MODEL_PATH)

RISK_WINDOW_SEC = settings.RISK_WINDOW_SEC
THROTTLE_RISK = settings.THROTTLE_RISK
RATE_LIMIT_PER_MIN = settings.RATE_LIMIT_PER_MIN
POLICY_PATH = _p(settings.POLICY_PATH)
OUTPUT_REDACT_KINDS = set(settings.OUTPUT_REDACT_KINDS)

ANOMALY_WINDOW_SEC = settings.ANOMALY_WINDOW_SEC
ANOMALY_INTERVAL_SEC = settings.ANOMALY_INTERVAL_SEC
AUTO_INVESTIGATE = settings.AUTO_INVESTIGATE
AGENT_USE_LLM = settings.AGENT_USE_LLM
AGENT_MODEL = settings.AGENT_MODEL or DEFAULT_MODEL

SIEM_INCIDENT_THRESHOLD = settings.SIEM_INCIDENT_THRESHOLD
SIEM_DEDUPE_SEC = settings.SIEM_DEDUPE_SEC
SIEM_INGEST_KEY = settings.SIEM_INGEST_KEY
SIEM_MAX_BATCH = settings.SIEM_MAX_BATCH
SIEM_MAX_BODY_BYTES = settings.SIEM_MAX_BODY_BYTES
SIEM_ENRICHMENT_PROVIDERS = list(settings.SIEM_ENRICHMENT_PROVIDERS)
VIRUSTOTAL_API_KEY = settings.VIRUSTOTAL_API_KEY
ABUSEIPDB_API_KEY = settings.ABUSEIPDB_API_KEY
TI_CACHE_TTL_SEC = settings.TI_CACHE_TTL_SEC


def get_database_url() -> str:
    """Resolve active SQLAlchemy database URL, respecting runtime overrides to DATABASE_URL or DB_PATH."""
    if DATABASE_URL != _INITIAL_DATABASE_URL:
        url = DATABASE_URL
    elif DB_PATH != _INITIAL_DB_PATH:
        url = _sqlite_url(DB_PATH)
    else:
        url = DATABASE_URL

    # Railway provides postgresql:// URLs; this project uses Psycopg 3.
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def is_production() -> bool:
    return str(ENVIRONMENT).lower() == "production"


def is_auth_enforced() -> bool:
    if AUTH_REQUIRED is not None:
        return bool(AUTH_REQUIRED)
    return is_production()


def effective_jwt_secret() -> str:
    if JWT_SECRET_KEY:
        return JWT_SECRET_KEY
    if is_production():
        raise RuntimeError("JWT_SECRET_KEY must be set when ENVIRONMENT=production")
    return _EPHEMERAL_DEV_JWT_SECRET


def should_auto_create_tables() -> bool:
    if AUTO_CREATE_TABLES is not None:
        return bool(AUTO_CREATE_TABLES)
    return not is_production()


def validate_enrichment_config() -> list[str]:
    """Validate threat-intel enrichment configuration.

    Returns a list of human-readable warning messages (no secrets).
    Missing API keys are not errors — providers fail safely and return None.
    """
    warnings: list[str] = []
    providers = list(SIEM_ENRICHMENT_PROVIDERS)
    if "virustotal" in providers and not VIRUSTOTAL_API_KEY:
        warnings.append(
            "SIEM_ENRICHMENT_PROVIDERS includes 'virustotal' but VIRUSTOTAL_API_KEY is empty; "
            "VirusTotal enrichment will be skipped (fail-safe)."
        )
    if "abuseipdb" in providers and not ABUSEIPDB_API_KEY:
        warnings.append(
            "SIEM_ENRICHMENT_PROVIDERS includes 'abuseipdb' but ABUSEIPDB_API_KEY is empty; "
            "AbuseIPDB enrichment will be skipped (fail-safe)."
        )
    unknown = [p for p in providers if p not in ("mock", "virustotal", "abuseipdb")]
    if unknown:
        warnings.append(
            f"SIEM_ENRICHMENT_PROVIDERS contains unknown providers {unknown}; they will be ignored."
        )
    if TI_CACHE_TTL_SEC < 60:
        warnings.append(
            f"TI_CACHE_TTL_SEC={TI_CACHE_TTL_SEC} is below 60s minimum; using 60s."
        )
    return warnings
