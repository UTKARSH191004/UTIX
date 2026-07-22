"""
Unified Threat Intelligence Connector  (checkpoint-enabled)
============================================================
Combines ThreatFox + abuse.ch + VirusTotal into one PostgreSQL database.

Features:
  - ThreatFox  → IOCs (IPs, domains, URLs, hashes)
  - abuse.ch   → URLhaus, MalwareBazaar, Feodo Tracker, SSLBL
  - VirusTotal → File/URL/IP/Domain scan reports

Checkpoint system:
  Each feed remembers the last-processed timestamp in the
  'ingestion_checkpoints' table.  On every run after the first,
  only new records (strictly newer than the saved mark) are
  ingested — the pipeline resumes from where it left off.

Setup:
    pip install -r requirements.txt
    psql -U postgres -f schema.sql
    psql -U postgres -d threat_intel -f checkpoint_migration.sql   # NEW
    Update DB_CONFIG and VT_API_KEY below
    python main.py
"""

import os
import sys
import time
import argparse
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import RealDictCursor

from scoring import (
    apply_time_decay,
    source_weight as get_source_weight,
)

# ── Configuration ─────────────────────────────────────────────
# All secrets and toggles now live in the environment / .env file.
# See .env.example — never hardcode API keys or passwords here.
from config import (
    DB_CONFIG,
    VT_API_KEY,
    ALIENVAULT_API_KEY,
    RUN_THREATFOX,
    RUN_ABUSECH,
    RUN_VIRUSTOTAL,
    RUN_ALIENVAULT,
    ALIENVAULT_PAGES,
)
# ──────────────────────────────────────────────────────────────


def get_db():
    """Connect to PostgreSQL."""
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        print(f"[✓] Connected to '{DB_CONFIG['dbname']}' on {DB_CONFIG['host']}:{DB_CONFIG['port']}")
        return conn
    except Exception as e:
        print(f"[✗] DB connection failed: {e}")
        sys.exit(1)


def get_source_id(conn, name: str) -> str:
    """Get source UUID by name."""
    cur = conn.cursor()
    cur.execute("SELECT id FROM sources WHERE name = %s", (name,))
    row = cur.fetchone()
    cur.close()
    if not row:
        raise ValueError(f"Source '{name}' not found. Did you run schema.sql?")
    return row[0]


def update_source_run(conn, source_id: str):
    """Update last_run and increment run_count."""
    cur = conn.cursor()
    cur.execute("""
        UPDATE sources SET last_run = NOW(), run_count = run_count + 1, status = 'active'
        WHERE id = %s
    """, (source_id,))
    conn.commit()
    cur.close()


def upsert_ioc(conn, source_id, ioc_value, ioc_type, threat_type=None,
               confidence=50, is_active=True, reporter=None,
               tags=None, country=None, first_seen=None, last_seen=None,
               _source_name: str = "") -> str:
    """Insert or update an IOC, return its UUID."""
    # Apply time decay to confidence
    decayed_conf = apply_time_decay(
        confidence,
        first_seen=first_seen,
        ioc_type=ioc_type,
    )

    cur = conn.cursor()
    cur.execute("""
        INSERT INTO iocs
            (source_id, ioc_value, ioc_type, threat_type, confidence,
             is_active, reporter, tags, country, first_seen, last_seen,
             decayed_confidence)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT (source_id, ioc_value, ioc_type)
        DO UPDATE SET
            confidence          = EXCLUDED.confidence,
            is_active           = EXCLUDED.is_active,
            last_seen           = EXCLUDED.last_seen,
            tags                = EXCLUDED.tags,
            decayed_confidence  = EXCLUDED.decayed_confidence
        RETURNING id
    """, (source_id, ioc_value, ioc_type, threat_type, confidence,
          is_active, reporter, tags, country, first_seen, last_seen,
          decayed_conf))
    ioc_id = cur.fetchone()[0]
    cur.close()
    return str(ioc_id)


def upsert_malware(conn, name: str) -> str:
    """Insert or get malware family, return UUID."""
    if not name or name.lower() in ("", "unknown", "none"):
        return None
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO malware_families (name)
        VALUES (%s)
        ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
        RETURNING id
    """, (name,))
    malware_id = cur.fetchone()[0]
    cur.close()
    return str(malware_id)


def link_ioc_malware(conn, ioc_id: str, malware_id: str, confidence: int = 50):
    """Link IOC to malware family."""
    if not malware_id:
        return
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO ioc_malware (ioc_id, malware_id, confidence)
        VALUES (%s, %s, %s)
        ON CONFLICT DO NOTHING
    """, (ioc_id, malware_id, confidence))
    cur.close()


# ──────────────────────────────────────────────────────────────
#  Checkpoint utilities
# ──────────────────────────────────────────────────────────────

# All feed keys the checkpoint system tracks
CHECKPOINT_KEYS = [
    "threatfox:recent",
    "abusech:urlhaus",
    "abusech:malwarebazaar",
    "abusech:feodo",
    "abusech:sslbl",
    "virustotal:scan",
]


def show_checkpoint_status(conn):
    """Print a table of current checkpoint values for every feed."""
    cur = conn.cursor()
    cur.execute("""
        SELECT checkpoint_key, checkpoint_value, last_updated,
               total_runs, total_processed
        FROM ingestion_checkpoints
        ORDER BY checkpoint_key
    """)
    rows = cur.fetchall()
    cur.close()

    print("\n" + "=" * 70)
    print("  Checkpoint Status")
    print("=" * 70)

    if not rows:
        print("  No checkpoints found. Run the ingestion pipeline at least once.")
    else:
        print(f"  {'Feed':<30} {'Last Marker':<26} {'Runs':>5} {'Total IOCs':>12}")
        print("  " + "-" * 66)
        for key, value, updated, runs, total in rows:
            marker = value[:25] if value else "—"
            print(f"  {key:<30} {marker:<26} {runs:>5} {total:>12,}")

    existing_keys = {r[0] for r in rows}
    missing = [k for k in CHECKPOINT_KEYS if k not in existing_keys]
    if missing:
        print("\n  Feeds not yet run (will start from scratch):")
        for k in missing:
            print(f"    • {k}")

    print("=" * 70 + "\n")


def reset_checkpoints(conn, keys: list):
    """Delete checkpoint rows for the given keys."""
    from checkpoint import CheckpointManager
    for key in keys:
        try:
            ckpt = CheckpointManager(conn, key)
            ckpt.reset()
            print(f"[checkpoint] Reset: '{key}'")
        except Exception as e:
            print(f"[checkpoint] Could not reset '{key}': {e}")




def write_last_ingest(conn, results: dict):
    """Write a _last_ingest_run marker so the frontend can show when data was last updated."""
    import json as _json
    total_new = sum(results.values())
    extra = _json.dumps({"sources": list(results.keys()), "total_new": total_new})
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO ingestion_checkpoints
            (checkpoint_key, checkpoint_value, extra_meta, last_updated, total_runs, total_processed)
        VALUES ('_last_ingest_run', NOW()::text, %s::jsonb, NOW(), 1, %s)
        ON CONFLICT (checkpoint_key) DO UPDATE SET
            checkpoint_value = NOW()::text,
            extra_meta       = EXCLUDED.extra_meta,
            last_updated     = NOW(),
            total_runs       = ingestion_checkpoints.total_runs + 1,
            total_processed  = ingestion_checkpoints.total_processed + EXCLUDED.total_processed
    """, (extra, total_new))
    conn.commit()
    cur.close()

# ══════════════════════════════════════════════════════════════
#  CONNECTORS
# ══════════════════════════════════════════════════════════════
from connectors.threatfox import run_threatfox
from connectors.abusech import run_abusech
from connectors.virustotal import run_virustotal
from connectors.alienvault import run_alienvault


# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Unified Threat Intelligence Connector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                      # run all enabled connectors (resume from checkpoint)
  python main.py --threatfox          # run ThreatFox only
  python main.py --abusech            # run abuse.ch only
  python main.py --all                # run all connectors
  python main.py --status             # show checkpoint status table
  python main.py --reset-all          # delete all checkpoints (next run = full re-ingest)
  python main.py --reset threatfox:recent abusech:feodo  # reset specific feeds
        """,
    )

    parser.add_argument("--threatfox",  action="store_true", help="Run ThreatFox only")
    parser.add_argument("--abusech",    action="store_true", help="Run abuse.ch only")
    parser.add_argument("--virustotal", action="store_true", help="Run VirusTotal only")
    parser.add_argument("--all",        action="store_true", help="Run all connectors")

    parser.add_argument(
        "--status",
        action="store_true",
        help="Show checkpoint status for all feeds and exit",
    )
    parser.add_argument(
        "--reset",
        nargs="+",
        metavar="KEY",
        help="Reset one or more checkpoint keys (e.g. threatfox:recent)",
    )
    parser.add_argument(
        "--reset-all",
        action="store_true",
        help="Reset ALL checkpoints. Next run will re-ingest everything.",
    )

    args = parser.parse_args()

    conn = get_db()

    # ── Checkpoint-only commands ──────────────────────────────
    if args.status:
        show_checkpoint_status(conn)
        conn.close()
        return

    if args.reset_all:
        print("\n[!] Resetting ALL checkpoints — next run will start from scratch.")
        reset_checkpoints(conn, CHECKPOINT_KEYS)
        conn.close()
        return

    if args.reset:
        reset_checkpoints(conn, args.reset)
        conn.close()
        return

    # ── Normal ingestion run ──────────────────────────────────
    run_all = args.all or not any([args.threatfox, args.abusech, args.virustotal])

    print("\n" + "=" * 55)
    print("  Unified Threat Intelligence Connector")
    print("=" * 55)

    show_checkpoint_status(conn)

    results = {}

    if run_all or args.threatfox:
        if RUN_THREATFOX:
            results["ThreatFox"] = run_threatfox(
                conn, get_source_id, upsert_ioc, upsert_malware,
                link_ioc_malware, update_source_run,
            )

    if run_all or args.abusech:
        if RUN_ABUSECH:
            results["abuse.ch"] = run_abusech(
                conn, get_source_id, upsert_ioc, upsert_malware,
                link_ioc_malware, update_source_run,
            )

    if run_all or args.virustotal:
        if RUN_VIRUSTOTAL:
            results["VirusTotal"] = run_virustotal(
                conn, get_source_id, upsert_ioc, upsert_malware,
                link_ioc_malware, update_source_run, VT_API_KEY,
            )
        else:
            print("\n[!] VirusTotal skipped — set RUN_VIRUSTOTAL=True and add your API key")

    if RUN_ALIENVAULT:
        results["AlienVault"] = run_alienvault(
            conn, get_source_id, upsert_ioc, upsert_malware,
            link_ioc_malware, update_source_run,
            api_key=ALIENVAULT_API_KEY,
            max_pages=ALIENVAULT_PAGES,
        )
    else:
        print("\n[!] AlienVault skipped — set RUN_ALIENVAULT=True and add your OTX API key")

    # Write last-ingest marker for the frontend
    if results:
        write_last_ingest(conn, results)

    # Cross-source deduplication & corroboration (UTIX v2):
    # same IOC seen by multiple sources → weighted-avg + corroboration
    # boost, then MISP decay applied on top.
    try:
        from corroborate import recompute_corroboration
        recompute_corroboration(conn)
    except Exception as e:
        print(f"[!] Corroboration recompute failed: {e}")

    conn.close()

    print("\n" + "=" * 55)
    print("  Summary")
    print("=" * 55)
    for source, count in results.items():
        print(f"  {source:<15} → {count} new IOCs ingested")
    print("=" * 55 + "\n")


# ══════════════════════════════════════════════════════════════
#  SCHEDULER  —  python main.py --schedule [--interval N]
# ══════════════════════════════════════════════════════════════
def run_scheduled(interval_minutes: int):
    """Run ingestion repeatedly, sleeping interval_minutes between runs."""
    print(f"\n[scheduler] Auto-ingestion every {interval_minutes} min. Press Ctrl+C to stop.")
    run_num = 0
    while True:
        run_num += 1
        started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[scheduler] ── Run #{run_num} at {started} ──────────────────")
        try:
            conn = get_db()

            run_all = True
            results = {}

            if run_all and RUN_THREATFOX:
                results["ThreatFox"] = run_threatfox(
                    conn, get_source_id, upsert_ioc, upsert_malware,
                    link_ioc_malware, update_source_run,
                )
            if run_all and RUN_ABUSECH:
                results["abuse.ch"] = run_abusech(
                    conn, get_source_id, upsert_ioc, upsert_malware,
                    link_ioc_malware, update_source_run,
                )
            if run_all and RUN_VIRUSTOTAL:
                results["VirusTotal"] = run_virustotal(
                    conn, get_source_id, upsert_ioc, upsert_malware,
                    link_ioc_malware, update_source_run, VT_API_KEY,
                )
            if run_all and RUN_ALIENVAULT:
                results["AlienVault"] = run_alienvault(
                    conn, get_source_id, upsert_ioc, upsert_malware,
                    link_ioc_malware, update_source_run,
                    api_key=ALIENVAULT_API_KEY,
                    max_pages=ALIENVAULT_PAGES,
                )

            if results:
                write_last_ingest(conn, results)

            try:
                from corroborate import recompute_corroboration
                recompute_corroboration(conn)
            except Exception as e:
                print(f"[scheduler] Corroboration recompute failed: {e}")

            conn.close()

            print("\n[scheduler] Run complete —", ", ".join(f"{s}: {n} new" for s, n in results.items()))
        except Exception as e:
            print(f"[scheduler] Run #{run_num} failed: {e}")

        print(f"[scheduler] Sleeping {interval_minutes} min until next run...")
        try:
            time.sleep(interval_minutes * 60)
        except KeyboardInterrupt:
            print("\n[scheduler] Stopped by user.")
            break


if __name__ == "__main__":
    import sys as _sys
    # Check for --schedule before normal argparse so it short-circuits cleanly
    if "--schedule" in _sys.argv or "--interval" in _sys.argv:
        interval = 30
        if "--interval" in _sys.argv:
            idx = _sys.argv.index("--interval")
            try:
                interval = int(_sys.argv[idx + 1])
            except (IndexError, ValueError):
                pass
        run_scheduled(interval)
    else:
        main()