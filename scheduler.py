"""
scheduler.py  —  UTIX Real-Time Background Scheduler
=====================================================
Runs all intelligence connectors automatically at configurable
intervals in background threads — no manual python main.py needed.

Architecture
------------
  • One thread per feed  (ThreatFox, abuse.ch, VirusTotal, AlienVault)
  • Each thread sleeps for its own interval then fetches
  • A shared SchedulerState object tracks status of every feed
  • Flask API reads SchedulerState for /api/scheduler/status
  • Dashboard polls that endpoint every 10 seconds for live updates

Default fetch intervals (configurable in FEED_INTERVALS below)
--------------------------------------------------------------
  ThreatFox   →  15 minutes  (publishes new IOCs every ~15 min)
  abuse.ch    →  30 minutes  (URLhaus/Feodo update frequently)
  AlienVault  →  60 minutes  (OTX pulses update hourly)
  VirusTotal  → 360 minutes  (rate-limited, run sparingly)

Usage
-----
  # Start the full UTIX stack (API + real-time scheduler):
  python scheduler.py

  # Or with custom intervals (minutes):
  python scheduler.py --threatfox 10 --abusech 20 --alienvault 45

  # Run once immediately then continue on schedule:
  python scheduler.py --run-now
"""

import sys
import time
import threading
import argparse
import traceback
from datetime import datetime, timezone
from typing import Optional

# ── Feed intervals (minutes) ─────────────────────────────────────────────────
FEED_INTERVALS = {
    "ThreatFox":  15,   # publishes every ~15 min
    "abuse.ch":   30,   # URLhaus updates every 30 min
    "AlienVault": 60,   # OTX pulses update hourly
    "VirusTotal": 360,  # rate-limited — every 6 hours
}


# ── Shared Scheduler State ────────────────────────────────────────────────────
class FeedState:
    """Tracks live status of a single feed."""

    def __init__(self, name: str, interval_minutes: int, enabled: bool = True):
        self.name              = name
        self.interval_minutes  = interval_minutes
        self.enabled           = enabled
        self.status            = "idle"        # idle | running | success | error
        self.last_run_at       = None          # datetime
        self.next_run_at       = None          # datetime
        self.last_ioc_count    = 0
        self.total_iocs        = 0
        self.run_count         = 0
        self.last_error        = None
        self.lock              = threading.Lock()

    def to_dict(self) -> dict:
        with self.lock:
            return {
                "name":             self.name,
                "enabled":          self.enabled,
                "status":           self.status,
                "interval_minutes": self.interval_minutes,
                "last_run_at":      self.last_run_at.isoformat() if self.last_run_at else None,
                "next_run_at":      self.next_run_at.isoformat() if self.next_run_at else None,
                "last_ioc_count":   self.last_ioc_count,
                "total_iocs":       self.total_iocs,
                "run_count":        self.run_count,
                "last_error":       self.last_error,
            }


class SchedulerState:
    """Global scheduler state — shared between threads and the Flask API."""

    def __init__(self):
        self.feeds: dict[str, FeedState] = {}
        self.running   = False
        self.started_at: Optional[datetime] = None
        self._lock = threading.Lock()

    def add_feed(self, name: str, interval: int, enabled: bool = True):
        self.feeds[name] = FeedState(name, interval, enabled)

    def to_dict(self) -> dict:
        with self._lock:
            return {
                "running":    self.running,
                "started_at": self.started_at.isoformat() if self.started_at else None,
                "feeds":      {k: v.to_dict() for k, v in self.feeds.items()},
            }


# Global singleton — imported by api.py
scheduler_state = SchedulerState()


# ── Feed Runner (one per feed) ─────────────────────────────────────────────────
def _feed_worker(
    state: FeedState,
    runner_fn,          # the actual run_* function
    runner_kwargs: dict,
    run_now: bool = False,
):
    """
    Background thread for a single feed.
    Sleeps for interval_minutes, then runs the connector, then sleeps again.
    """
    first_run = True

    while scheduler_state.running and state.enabled:
        now = datetime.now(timezone.utc)

        # On first iteration, either run immediately or wait the full interval
        if first_run and not run_now:
            # Stagger starts so all feeds don't hammer the DB simultaneously
            stagger = {
                "ThreatFox":  0,
                "abuse.ch":   30,       # 30 seconds after start
                "AlienVault": 60,       # 60 seconds after start
                "VirusTotal": 90,
            }.get(state.name, 0)

            with state.lock:
                state.status     = "idle"
                state.next_run_at = datetime.now(timezone.utc).replace(
                    second=0, microsecond=0
                )
            print(f"  [{state.name}] Waiting {stagger}s before first run...")
            time.sleep(stagger)
            first_run = False

        # ── Run the connector ──────────────────────────────────────────────
        with state.lock:
            state.status      = "running"
            state.last_run_at = datetime.now(timezone.utc)
            state.last_error  = None

        print(f"\n[scheduler → {state.name}] Starting fetch at "
              f"{state.last_run_at.strftime('%H:%M:%S UTC')}")

        try:
            count = runner_fn(**runner_kwargs)

            with state.lock:
                state.status         = "success"
                state.last_ioc_count = count
                state.total_iocs    += count
                state.run_count     += 1
                state.next_run_at    = datetime.fromtimestamp(
                    time.time() + state.interval_minutes * 60, tz=timezone.utc
                )

            print(f"[scheduler → {state.name}] ✓ Done — {count} new IOCs. "
                  f"Next run in {state.interval_minutes} min.")

        except Exception as e:
            err = str(e)
            with state.lock:
                state.status     = "error"
                state.last_error = err
                state.next_run_at = datetime.fromtimestamp(
                    time.time() + state.interval_minutes * 60, tz=timezone.utc
                )
            print(f"[scheduler → {state.name}] ✗ Error: {err}")
            traceback.print_exc()

        # ── Sleep until next run ───────────────────────────────────────────
        sleep_seconds = state.interval_minutes * 60
        slept = 0
        while slept < sleep_seconds and scheduler_state.running and state.enabled:
            time.sleep(1)
            slept += 1

    print(f"[scheduler → {state.name}] Thread stopped.")


# ── Main Scheduler Entry Point ─────────────────────────────────────────────────
def start_scheduler(
    intervals: dict = None,
    run_now: bool = False,
):
    """
    Start all feed threads. This function blocks until Ctrl+C.

    Parameters
    ----------
    intervals : dict   Override default intervals, e.g. {"ThreatFox": 10}
    run_now   : bool   If True, all feeds run immediately on startup
    """
    # Import config and helpers from main.py
    import main as m

    merged_intervals = {**FEED_INTERVALS, **(intervals or {})}

    # Initialise state
    scheduler_state.running    = True
    scheduler_state.started_at = datetime.now(timezone.utc)

    feeds_config = [
        ("ThreatFox",  m.RUN_THREATFOX,  merged_intervals["ThreatFox"]),
        ("abuse.ch",   m.RUN_ABUSECH,    merged_intervals["abuse.ch"]),
        ("AlienVault", m.RUN_ALIENVAULT, merged_intervals["AlienVault"]),
        ("VirusTotal", m.RUN_VIRUSTOTAL, merged_intervals["VirusTotal"]),
    ]

    for name, enabled, interval in feeds_config:
        scheduler_state.add_feed(name, interval, enabled)

    # Build runner kwargs for each feed
    common = dict(
        conn           = None,   # created fresh per-run inside wrapper
        get_source_id  = m.get_source_id,
        upsert_ioc     = m.upsert_ioc,
        upsert_malware = m.upsert_malware,
        link_ioc_malware = m.link_ioc_malware,
        update_source_run = m.update_source_run,
    )

    # Wrapper: creates a fresh DB connection per run
    def make_runner(feed_name: str):
        def runner(**kwargs):
            conn = m.get_db()
            count = 0
            try:
                if feed_name == "ThreatFox":
                    count = m.run_threatfox(
                        conn, m.get_source_id, m.upsert_ioc, m.upsert_malware,
                        m.link_ioc_malware, m.update_source_run,
                    )
                elif feed_name == "abuse.ch":
                    count = m.run_abusech(
                        conn, m.get_source_id, m.upsert_ioc, m.upsert_malware,
                        m.link_ioc_malware, m.update_source_run,
                    )
                elif feed_name == "VirusTotal" and m.RUN_VIRUSTOTAL:
                    count = m.run_virustotal(
                        conn, m.get_source_id, m.upsert_ioc, m.upsert_malware,
                        m.link_ioc_malware, m.update_source_run, m.VT_API_KEY,
                    )
                elif feed_name == "AlienVault" and m.RUN_ALIENVAULT:
                    count = m.run_alienvault(
                        conn, m.get_source_id, m.upsert_ioc, m.upsert_malware,
                        m.link_ioc_malware, m.update_source_run,
                        api_key=m.ALIENVAULT_API_KEY,
                        max_pages=m.ALIENVAULT_PAGES,
                    )
                if count:
                    m.write_last_ingest(conn, {feed_name: count})
                    # UTIX v2: refresh cross-source corroboration + decay
                    try:
                        from corroborate import recompute_corroboration
                        recompute_corroboration(conn, verbose=False)
                    except Exception as e:
                        print(f"[scheduler] corroboration recompute failed: {e}")
            finally:
                conn.close()
            return count
        return runner

    # Launch one thread per enabled feed
    threads = []
    for name, enabled, interval in feeds_config:
        if not enabled:
            print(f"[scheduler] {name} disabled — skipping thread.")
            continue
        state  = scheduler_state.feeds[name]
        runner = make_runner(name)
        t = threading.Thread(
            target=_feed_worker,
            args=(state, runner, {}, run_now),
            name=f"utix-{name.lower().replace('.','').replace(' ','-')}",
            daemon=True,
        )
        t.start()
        threads.append(t)
        print(f"[scheduler] Started thread for {name} "
              f"(interval={interval}min, run_now={run_now})")

    print(f"\n[scheduler] All {len(threads)} feed threads running.")
    print("[scheduler] Press Ctrl+C to stop.\n")

    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[scheduler] Stopping all feed threads...")
        scheduler_state.running = False
        for t in threads:
            t.join(timeout=5)
        print("[scheduler] All threads stopped. Goodbye.")


def stop_scheduler():
    """Signal all threads to stop (called from API or tests)."""
    scheduler_state.running = False


# ── CLI Entry Point ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="UTIX Real-Time Background Scheduler",
        epilog="""
Examples:
  python scheduler.py                          # default intervals
  python scheduler.py --run-now               # fetch immediately on start
  python scheduler.py --threatfox 10          # ThreatFox every 10 min
  python scheduler.py --abusech 20 --alienvault 45
  python scheduler.py --run-now --threatfox 5 --abusech 15
        """
    )
    parser.add_argument("--run-now",    action="store_true",
                        help="Run all enabled feeds immediately on startup")
    parser.add_argument("--threatfox",  type=int, metavar="MIN",
                        help=f"ThreatFox interval in minutes (default {FEED_INTERVALS['ThreatFox']})")
    parser.add_argument("--abusech",    type=int, metavar="MIN",
                        help=f"abuse.ch interval in minutes (default {FEED_INTERVALS['abuse.ch']})")
    parser.add_argument("--alienvault", type=int, metavar="MIN",
                        help=f"AlienVault interval in minutes (default {FEED_INTERVALS['AlienVault']})")
    parser.add_argument("--virustotal", type=int, metavar="MIN",
                        help=f"VirusTotal interval in minutes (default {FEED_INTERVALS['VirusTotal']})")

    args = parser.parse_args()

    custom = {}
    if args.threatfox:  custom["ThreatFox"]  = args.threatfox
    if args.abusech:    custom["abuse.ch"]   = args.abusech
    if args.alienvault: custom["AlienVault"] = args.alienvault
    if args.virustotal: custom["VirusTotal"] = args.virustotal

    print("\n" + "=" * 55)
    print("  UTIX Real-Time Scheduler")
    print("=" * 55)
    print(f"  ThreatFox   →  every {custom.get('ThreatFox',  FEED_INTERVALS['ThreatFox']):>3} min")
    print(f"  abuse.ch    →  every {custom.get('abuse.ch',   FEED_INTERVALS['abuse.ch']):>3} min")
    print(f"  AlienVault  →  every {custom.get('AlienVault', FEED_INTERVALS['AlienVault']):>3} min")
    print(f"  VirusTotal  →  every {custom.get('VirusTotal', FEED_INTERVALS['VirusTotal']):>3} min")
    print(f"  Run now     →  {args.run_now}")
    print("=" * 55 + "\n")

    start_scheduler(intervals=custom, run_now=args.run_now)
