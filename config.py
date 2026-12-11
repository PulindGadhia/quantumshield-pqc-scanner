"""Environment configuration, loaded at process startup."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATABASE_URL = os.getenv("QUANTUMSHIELD_DATABASE_URL", f"sqlite:///{ROOT / 'data' / 'quantumshield.db'}")
ALLOW_PRIVATE_TARGETS = os.getenv("QUANTUMSHIELD_ALLOW_PRIVATE_TARGETS", "false").lower() == "true"
API_KEY = os.getenv("QUANTUMSHIELD_API_KEY", "")
ACCOUNTS_ENABLED = os.getenv("QUANTUMSHIELD_ACCOUNTS_ENABLED", "false").lower() == "true"
SIGNUP_ENABLED = os.getenv("QUANTUMSHIELD_SIGNUP_ENABLED", "true").lower() == "true"
PASSWORD_LOGIN_ENABLED = os.getenv("QUANTUMSHIELD_PASSWORD_LOGIN_ENABLED", "true").lower() == "true"
GOOGLE_CLIENT_ID = os.getenv("QUANTUMSHIELD_GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.getenv("QUANTUMSHIELD_GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.getenv("QUANTUMSHIELD_GOOGLE_REDIRECT_URI", "")
SCAN_TIMEOUT = float(os.getenv("QUANTUMSHIELD_SCAN_TIMEOUT", "10"))
MAX_CONCURRENT_SCANS = int(os.getenv("QUANTUMSHIELD_MAX_CONCURRENT_SCANS", "4"))
if not 1 <= SCAN_TIMEOUT <= 60 or not 1 <= MAX_CONCURRENT_SCANS <= 16:
    raise ValueError("Scan timeout must be 1–60 seconds; concurrency must be 1–16")
