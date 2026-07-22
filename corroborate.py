"""
corroborate.py  —  Cross-Source Deduplication & Corroboration
==============================================================
The same IP reported by ThreatFox *and* Feodo Tracker is one threat
entity with two sightings — and two independent sources vouching for
it should raise our confidence (Section 2.4 of the architecture doc).

This module:
  1. Groups iocs by (ioc_value, ioc_type) across all sources.
  2. For every group, computes the full multi-vendor confidence:
        weight_i      = reliability_i × recency_factor(days_ago_i)
        weighted_avg  = Σ(score_i × w_i) / Σ(w_i)
        corroboration = pairwise agreement matrix
        final         = clamp(weighted_avg + corroboration, 0, 100)
  3. Applies MISP decay to that corroborated score and writes
     `corroborated_confidence`, `decayed_confidence`, `source_count`
     back onto every member row.

Run standalone:
    python corroborate.py            # recompute everything
    python corroborate.py --multi    # only multi-source groups (faster)

Or call `recompute_corroboration(conn)` after any ingestion run —
main.py and scheduler.py do this automatically.
"""

import argparse
from datetime import datetime, timezone

import psycopg2
from psycopg2.extras import RealDictCursor

from scoring import (
    get_reliability,
    compute_multi_source_confidence,
    apply_time_decay,
    is_revoked,
    days_since,
)


def recompute_corroboration(conn, multi_only: bool = False, verbose: bool = True) -> dict:
    """
    Recompute corroborated + decayed confidence for all IOC identity groups.

    Parameters
    ----------
    conn       : open psycopg2 connection
    multi_only : if True, skip single-source IOCs (their corroborated
                 score equals their own score anyway) — much faster on
                 large databases.

    Returns a summary dict: {groups, multi_source_groups, rows_updated,
    revoked}.
    """
    now = datetime.now(timezone.utc)
    cur = conn.cursor(cursor_factory=RealDictCursor)

    having = "HAVING COUNT(DISTINCT i.source_id) > 1" if multi_only else ""
    cur.execute(f"""
        SELECT i.ioc_value, i.ioc_type,
               ARRAY_AGG(i.id::text)               AS ids,
               ARRAY_AGG(s.name)                   AS source_names,
               ARRAY_AGG(COALESCE(i.confidence,50)) AS confidences,
               ARRAY_AGG(i.last_seen)              AS last_seens,
               MIN(i.first_seen)                   AS first_seen
        FROM iocs i
        JOIN sources s ON s.id = i.source_id
        GROUP BY i.ioc_value, i.ioc_type
        {having}
    """)
    groups = cur.fetchall()

    upd = conn.cursor()
    stats = {"groups": len(groups), "multi_source_groups": 0,
             "rows_updated": 0, "revoked": 0}

    for g in groups:
        n_sources = len(set(g["source_names"]))
        if n_sources > 1:
            stats["multi_source_groups"] += 1

        scores        = [int(c) for c in g["confidences"]]
        reliabilities = [max(get_reliability(name), 0.50)  # unknown → mild trust
                         for name in g["source_names"]]
        days_ago_list = [days_since(ls, now) or 0.0 for ls in g["last_seens"]]

        if n_sources > 1:
            corroborated = compute_multi_source_confidence(
                scores, reliabilities, days_ago_list)
        else:
            corroborated = scores[0]

        decayed = apply_time_decay(
            corroborated,
            first_seen=g["first_seen"],
            ioc_type=g["ioc_type"],
            now=now,
        )
        revoked = is_revoked(decayed, g["ioc_type"])
        if revoked:
            stats["revoked"] += 1

        upd.execute("""
            UPDATE iocs SET
                corroborated_confidence = %s,
                decayed_confidence      = %s,
                source_count            = %s,
                is_active               = CASE WHEN %s THEN FALSE ELSE is_active END
            WHERE id = ANY(%s::uuid[])
        """, (corroborated, decayed, n_sources, revoked, g["ids"]))
        stats["rows_updated"] += upd.rowcount

    conn.commit()
    upd.close()
    cur.close()

    if verbose:
        print(f"[corroborate] {stats['groups']} identity groups "
              f"({stats['multi_source_groups']} multi-source), "
              f"{stats['rows_updated']} rows updated, "
              f"{stats['revoked']} auto-revoked by decay.")
    return stats


def _main():
    from config import DB_CONFIG
    ap = argparse.ArgumentParser(description="UTIX corroboration recompute")
    ap.add_argument("--multi", action="store_true",
                    help="only recompute multi-source groups")
    args = ap.parse_args()

    conn = psycopg2.connect(**DB_CONFIG)
    try:
        recompute_corroboration(conn, multi_only=args.multi)
    finally:
        conn.close()


if __name__ == "__main__":
    _main()
