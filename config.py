"""Environment configuration, loaded at process startup."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATABASE_URL = os.getenv("QUANTUMSHIELD_DATABASE_URL", f"sqlite:///{ROOT / 'data' / 'quantumshield.db'}")
ALLOW_PRIVATE_TARGETS = os.getenv("QUANTUMSHIELD_ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
API_KEY = os.getenv("QUANTUMSHIELD_API_KEY", "")
SCAN_TIMEOUT = float(os.getenv("QUANTUMSHIELD_SCAN_TIMEOUT", "10"))
MAX_CONCURRENT_SCANS = int(os.getenv("QUANTUMSHIELD_MAX_CONCURRENT_SCANS", "4"))
if not 1 <= SCAN_TIMEOUT <= 60 or not 1 <= MAX_CONCURRENT_SCANS <= 16:
    raise ValueError("Scan timeout must be 1–60 seconds; concurrency must be 1–16")
