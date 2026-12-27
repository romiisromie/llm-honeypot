"""Settings, read from environment variables."""

import os
from dataclasses import dataclass


def _flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    admin_token: str = ""
    db_path: str = "honeypot.db"
    max_records: int = 10_000
    threshold: float = 0.5
    demo: bool = False
    proxy_hops: int = 0
    ml_model: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            admin_token=os.getenv("HONEYPOT_ADMIN_TOKEN", "").strip(),
            db_path=os.getenv("HONEYPOT_DB", cls.db_path),
            max_records=int(os.getenv("HONEYPOT_MAX_RECORDS", cls.max_records)),
            threshold=float(os.getenv("HONEYPOT_THRESHOLD", cls.threshold)),
            demo=_flag("HONEYPOT_DEMO"),
            proxy_hops=int(os.getenv("HONEYPOT_PROXY_HOPS", cls.proxy_hops)),
            ml_model=os.getenv("HONEYPOT_ML_MODEL", "").strip(),
        )
