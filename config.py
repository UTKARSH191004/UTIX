"""
config.py  —  UTIX Central Configuration
=========================================
All secrets and tunables live in environment variables (or a local
`.env` file — see `.env.example`).  Nothing sensitive is hardcoded.

Load order:
  1. Real environment variables (highest priority)
  2. `.env` file in the project root (simple KEY=VALUE lines)
  3. Defaults defined here
"""

import os

# ── Tiny .env loader (no external dependency) ────────────────────────────────
def _load_dotenv(path: str = None) -> None:
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                key, val = key.strip(), val.strip().strip('"').strip("'")
                # real environment always wins
                os.environ.setdefault(key, val)
    except OSError:
        pass

_load_dotenv()


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


# ── PostgreSQL ────────────────────────────────────────────────────────────────
DB_CONFIG = {
    "host":     os.environ.get("UTIX_DB_HOST", "localhost"),
    "port":     int(os.environ.get("UTIX_DB_PORT", "5432")),
    "dbname":   os.environ.get("UTIX_DB_NAME", "threat_intel"),
    "user":     os.environ.get("UTIX_DB_USER", "postgres"),
    "password": os.environ.get("UTIX_DB_PASSWORD", ""),
    "sslmode":  os.environ.get("UTIX_DB_SSLMODE", "prefer"),
}

# ── Connector API keys (never commit real values) ────────────────────────────
VT_API_KEY         = os.environ.get("UTIX_VT_API_KEY", "")
ALIENVAULT_API_KEY = os.environ.get("UTIX_OTX_API_KEY", "")

# ── Feed toggles ──────────────────────────────────────────────────────────────
RUN_THREATFOX  = _bool("UTIX_RUN_THREATFOX",  True)
RUN_ABUSECH    = _bool("UTIX_RUN_ABUSECH",    True)
RUN_VIRUSTOTAL = _bool("UTIX_RUN_VIRUSTOTAL", bool(VT_API_KEY))
RUN_ALIENVAULT = _bool("UTIX_RUN_ALIENVAULT", bool(ALIENVAULT_API_KEY))

ALIENVAULT_PAGES = int(os.environ.get("UTIX_OTX_PAGES", "5"))

# ── API server ────────────────────────────────────────────────────────────────
# If UTIX_API_KEY is set, every /api/* request must carry it in the
# `X-API-Key` header (or `?api_key=` query param).  /api/health stays open.
API_AUTH_KEY = os.environ.get("UTIX_API_KEY", "")
API_HOST     = os.environ.get("UTIX_API_HOST", "0.0.0.0")
API_PORT     = int(os.environ.get("UTIX_API_PORT", "5000"))
API_DEBUG    = _bool("UTIX_API_DEBUG", False)

# ── Export defaults (self-cleaning blocklist) ────────────────────────────────
# Only IOCs whose *decayed* (or corroborated+decayed) confidence is at or
# above this threshold — and which are not auto-revoked — make it into
# exported blocklists / rules.  Because decay runs continuously, stale
# entries fall out of the exports automatically.
EXPORT_MIN_CONFIDENCE = int(os.environ.get("UTIX_EXPORT_MIN_CONFIDENCE", "70"))
EXPORT_MAX_ITEMS      = int(os.environ.get("UTIX_EXPORT_MAX_ITEMS", "50000"))
