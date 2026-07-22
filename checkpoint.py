"""
checkpoint.py  —  Checkpoint Manager for the Ingestion Pipeline
===============================================================
Provides a simple, DB-backed checkpoint system that lets each
connector feed remember its last-processed position and resume
from there on the next run instead of restarting from scratch.

Usage (inside a connector):
    from checkpoint import CheckpointManager

    ckpt = CheckpointManager(conn, "abusech:urlhaus")
    last_ts = ckpt.get_timestamp()          # datetime or None on first run

    # … process only rows where date > last_ts …

    ckpt.save_timestamp(latest_seen_dt, rows_processed=n)

Public API
----------
CheckpointManager(conn, key)
    conn  : psycopg2 connection (must already be open)
    key   : unique feed identifier, e.g. "threatfox:recent"

.get()  -> str | None
    Returns the raw checkpoint_value string, or None on first run.

.get_timestamp()  -> datetime | None
    Parses checkpoint_value as an ISO-8601 datetime (UTC).

.get_int()  -> int | None
    Parses checkpoint_value as an integer (e.g. offset cursor).

.save(value: str, rows_processed: int = 0, extra: dict = None)
    Persist a new raw value.

.save_timestamp(dt: datetime, rows_processed: int = 0, extra: dict = None)
    Persist a datetime as an ISO-8601 string.

.save_int(n: int, rows_processed: int = 0, extra: dict = None)
    Persist an integer cursor.

.reset()
    Delete the checkpoint so the next run starts from scratch.
"""

import json
from datetime import datetime, timezone


class CheckpointManager:
    """Manages a single per-feed checkpoint stored in PostgreSQL."""

    TABLE = "ingestion_checkpoints"

    def __init__(self, conn, key: str):
        if not key or ":" not in key:
            raise ValueError(
                f"checkpoint key must be '<connector>:<feed>', got: {key!r}"
            )
        self._conn = conn
        self._key = key

    # ── Reading ───────────────────────────────────────────────

    def get(self) -> "str | None":
        """Return raw checkpoint_value, or None on first run."""
        cur = self._conn.cursor()
        cur.execute(
            f"SELECT checkpoint_value FROM {self.TABLE} WHERE checkpoint_key = %s",
            (self._key,),
        )
        row = cur.fetchone()
        cur.close()
        return row[0] if row else None

    def get_timestamp(self) -> "datetime | None":
        """
        Return checkpoint_value parsed as a UTC-aware datetime.
        Returns None when no checkpoint exists yet (first run).
        """
        raw = self.get()
        if raw is None:
            return None
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError as exc:
            raise ValueError(
                f"Checkpoint '{self._key}' value {raw!r} is not a valid ISO-8601 "
                f"datetime. Did you use save_timestamp() to write it?"
            ) from exc

    def get_int(self) -> "int | None":
        """
        Return checkpoint_value parsed as an integer cursor.
        Returns None when no checkpoint exists yet (first run).
        """
        raw = self.get()
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError as exc:
            raise ValueError(
                f"Checkpoint '{self._key}' value {raw!r} is not an integer. "
                f"Did you use save_int() to write it?"
            ) from exc

    def get_extra(self) -> "dict | None":
        """Return the extra_meta JSONB field, or None."""
        cur = self._conn.cursor()
        cur.execute(
            f"SELECT extra_meta FROM {self.TABLE} WHERE checkpoint_key = %s",
            (self._key,),
        )
        row = cur.fetchone()
        cur.close()
        return row[0] if row else None

    def summary(self) -> dict:
        """Return a dict with all checkpoint fields (useful for logging)."""
        cur = self._conn.cursor()
        cur.execute(
            f"""
            SELECT checkpoint_key, checkpoint_value, extra_meta,
                   last_updated, total_runs, total_processed
            FROM {self.TABLE}
            WHERE checkpoint_key = %s
            """,
            (self._key,),
        )
        row = cur.fetchone()
        cur.close()
        if not row:
            return {"key": self._key, "exists": False}
        return {
            "key":             row[0],
            "exists":          True,
            "checkpoint_value": row[1],
            "extra_meta":      row[2],
            "last_updated":    row[3].isoformat() if row[3] else None,
            "total_runs":      row[4],
            "total_processed": row[5],
        }

    # ── Writing ───────────────────────────────────────────────

    def save(self, value: str, rows_processed: int = 0, extra: "dict | None" = None):
        """
        Upsert the checkpoint row.

        Parameters
        ----------
        value          : new checkpoint value (raw string)
        rows_processed : number of new records handled in this run
                         (accumulated in total_processed)
        extra          : optional dict serialised to JSONB extra_meta
        """
        extra_json = json.dumps(extra) if extra is not None else None
        cur = self._conn.cursor()
        cur.execute(
            f"""
            INSERT INTO {self.TABLE}
                (checkpoint_key, checkpoint_value, extra_meta,
                 last_updated, total_runs, total_processed)
            VALUES (%s, %s, %s::jsonb, NOW(), 1, %s)
            ON CONFLICT (checkpoint_key) DO UPDATE SET
                checkpoint_value = EXCLUDED.checkpoint_value,
                extra_meta       = EXCLUDED.extra_meta,
                last_updated     = NOW(),
                total_runs       = {self.TABLE}.total_runs + 1,
                total_processed  = {self.TABLE}.total_processed + EXCLUDED.total_processed
            """,
            (self._key, str(value), extra_json, rows_processed),
        )
        self._conn.commit()
        cur.close()

    def save_timestamp(
        self,
        dt: datetime,
        rows_processed: int = 0,
        extra: "dict | None" = None,
    ):
        """Persist a datetime as an ISO-8601 string (UTC-normalised)."""
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        self.save(dt.isoformat(), rows_processed=rows_processed, extra=extra)

    def save_int(self, n: int, rows_processed: int = 0, extra: "dict | None" = None):
        """Persist an integer cursor."""
        self.save(str(n), rows_processed=rows_processed, extra=extra)

    # ── Housekeeping ──────────────────────────────────────────

    def reset(self):
        """
        Delete the checkpoint row.
        The next run will treat this feed as if it has never been run.
        """
        cur = self._conn.cursor()
        cur.execute(
            f"DELETE FROM {self.TABLE} WHERE checkpoint_key = %s",
            (self._key,),
        )
        self._conn.commit()
        cur.close()
        print(f"[checkpoint] Reset: '{self._key}' cleared — next run starts from scratch.")