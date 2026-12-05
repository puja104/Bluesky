"""Application settings.

All configuration is read from environment variables (prefixed with
``SECURESTART_``) or from a local ``.env`` file. Nothing sensitive is
hard-coded here; see ``backend/.env.example`` for the available options.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/ directory, so the default SQLite file location does not depend on
# the directory the server happens to be started from.
BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_DIR = BACKEND_DIR.parent
DEFAULT_DATABASE_URL = f"sqlite:///{BACKEND_DIR / 'securestart.db'}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECURESTART_",
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SecureStart API"
    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    database_url: str = DEFAULT_DATABASE_URL

    # Largest network that can be added to the authorized scope (a /16 in IPv4).
    max_scope_addresses: int = Field(default=65_536, ge=1, le=16_777_216)

    # Scanning (Phase 2)
    # Path to the nmap executable; found on PATH when not set.
    nmap_path: str | None = None
    # Largest target a single scan may cover (a /20 in IPv4).
    max_scan_addresses: int = Field(default=4_096, ge=1, le=65_536)
    # Scans are stopped after this many seconds.
    scan_timeout_seconds: int = Field(default=3_600, ge=10, le=86_400)
    # How many scans may run at the same time.
    max_concurrent_scans: int = Field(default=1, ge=1, le=8)
    # Raw Nmap XML output is kept here (gitignored).
    scan_output_dir: Path = PROJECT_DIR / "scans"

    # Vulnerability assessment (Phase 3)
    # Optional free NVD API key (https://nvd.nist.gov/developers/request-an-api-key).
    # Raises the rate limit; keep it in backend/.env, never in code.
    nvd_api_key: SecretStr | None = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_timeout_seconds: int = Field(default=30, ge=5, le=300)
    # NVD results for a product version are reused for this long.
    nvd_cache_hours: int = Field(default=24, ge=0, le=720)

    # Origins allowed to call the API from a browser (the React dev server by
    # default). Never use "*" together with credentials.
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    """Return the cached settings instance."""
    return Settings()
