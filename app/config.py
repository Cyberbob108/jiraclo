import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Database URL: SQLite default or postgresql
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'tracker.db'}")

SECRET_KEY = os.environ.get("SECRET_KEY", "minijira-insecure-secret-key-change-in-production-123456789")

DEBUG = os.environ.get("DEBUG", "false").lower() in ("1", "true", "yes")
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "auto").strip().lower()
SEED_DEMO_ON_STARTUP = os.environ.get("SEED_DEMO", "false").lower() in ("1", "true", "yes")
ADMIN_BOOTSTRAP_USERNAME = os.environ.get("ADMIN_BOOTSTRAP_USERNAME", "admin").strip().lower()
ADMIN_BOOTSTRAP_EMAIL = os.environ.get("ADMIN_BOOTSTRAP_EMAIL", "admin@mymitraa.com").strip()
ADMIN_BOOTSTRAP_PASSWORD = os.environ.get("ADMIN_BOOTSTRAP_PASSWORD", "")

# SQLite db path helper
def get_sqlite_db_path() -> Path:
    if DATABASE_URL.startswith("sqlite:///"):
        path_str = DATABASE_URL[len("sqlite:///"):]
        return Path(path_str)
    return BASE_DIR / "tracker.db"
