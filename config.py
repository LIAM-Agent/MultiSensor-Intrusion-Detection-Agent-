import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    report_dir: Path
    correlation_window_seconds: int
    correlation_lateness_seconds: int = 120
    correlation_max_groups: int = 512
    correlation_max_evidence: int = 64

    def __post_init__(self) -> None:
        if self.correlation_window_seconds <= 0:
            raise ValueError("CORRELATION_WINDOW_SECONDS doit être strictement positif.")
        if self.correlation_lateness_seconds < 0:
            raise ValueError("CORRELATION_LATENESS_SECONDS doit être positif ou nul.")
        if self.correlation_max_groups <= 0:
            raise ValueError("CORRELATION_MAX_GROUPS doit être strictement positif.")
        if self.correlation_max_evidence <= 0:
            raise ValueError("CORRELATION_MAX_EVIDENCE doit être strictement positif.")

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv(PROJECT_ROOT / ".env")
        window = int(os.getenv("CORRELATION_WINDOW_SECONDS", "60"))
        return cls(
            data_dir=PROJECT_ROOT / os.getenv("DATA_DIR", "data"),
            report_dir=PROJECT_ROOT / os.getenv("SOC_REPORT_DIR", "reports/output"),
            correlation_window_seconds=window,
            correlation_lateness_seconds=int(os.getenv("CORRELATION_LATENESS_SECONDS", "120")),
            correlation_max_groups=int(os.getenv("CORRELATION_MAX_GROUPS", "512")),
            correlation_max_evidence=int(os.getenv("CORRELATION_MAX_EVIDENCE", "64")),
        )
