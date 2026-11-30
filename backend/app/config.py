"""Runtime configuration, read from environment variables."""
import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./data/files.db"))
    storage_dir: Path = field(default_factory=lambda: Path(os.getenv("STORAGE_DIR", "./data/files")))
    quarantine_dir: Path = field(default_factory=lambda: Path(os.getenv("QUARANTINE_DIR", "./data/quarantine")))
    max_upload_bytes: int = field(default_factory=lambda: int(os.getenv("MAX_UPLOAD_MB", "25")) * 1024 * 1024)

    # Threat detection
    yara_rules_dir: Path = field(default_factory=lambda: Path(os.getenv("YARA_RULES_DIR", "./rules/yara")))
    bad_hashes_file: Path = field(default_factory=lambda: Path(os.getenv("BAD_HASHES_FILE", "./rules/bad_hashes.txt")))
    clamav_enabled: bool = field(default_factory=lambda: _bool("CLAMAV_ENABLED", True))
    clamav_host: str = field(default_factory=lambda: os.getenv("CLAMAV_HOST", "localhost"))
    clamav_port: int = field(default_factory=lambda: int(os.getenv("CLAMAV_PORT", "3310")))
    clamav_timeout: float = field(default_factory=lambda: float(os.getenv("CLAMAV_TIMEOUT", "60")))
    # If a scanner is unavailable: fail closed => quarantine the file, fail open => accept it.
    scan_fail_closed: bool = field(default_factory=lambda: _bool("SCAN_FAIL_CLOSED", False))

    cors_origins: list = field(
        default_factory=lambda: [
            o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()
        ]
    )

    def ensure_dirs(self) -> None:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            Path(self.database_url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)


settings = Settings()
