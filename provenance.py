"""
provenance.py  —  Explainable Confidence (Pillar 1)
====================================================
Builds a "score provenance card" for any IOC: exactly WHY its score
is what it is, and where it is in its lifecycle.

The card shows:
  • every source that vouched (sighting), with its reliability weight,
    recency factor and effective weight
  • the weighted average across sources
  • the pairwise corroboration adjustment
  • the decay rule applied (lifetime, decayPound, revoke threshold)
  • how many points decay has eaten so far
  • the projected calendar dates for half-life and auto-revocation

Commercial TIPs give you a black-box number.  UTIX shows its work.
"""

from datetime import datetime, timedelta, timezone

from psycopg2.extras import RealDictCursor

from scoring import (
    get_reliability,
    recency_factor,
    vendor_weight,
    calculate_multi_vendor_corroboration,
    apply_time_decay,
    days_until_revoke,
    days_since,
    is_revoked,
    DECAY_RULES,
    DEFAULT_DECAY_RULE,
)


def build_provenance_card(conn, ioc_value: str = None, ioc_id: str = None) -> dict:
    """
    Build the full provenance card for one IOC identity
    (all sightings sharing the same ioc_value + ioc_type).
    Lookup by exact ioc_value or by any sighting's UUID.
    """
    cur = conn.cursor(cursor_factory=RealDictCursor)

    if ioc_id:
        cur.execute("SELECT ioc_value, ioc_type FROM iocs WHERE id = %s", (ioc_id,))
        row = cur.fetchone()
        if not row:
            cur.close()
            return {"error": "IOC id not found"}
        ioc_value, ioc_type = row["ioc_value"], row["ioc_type"]
    else:
        cur.execute("""
            SELECT ioc_value, ioc_type FROM iocs
            WHERE ioc_value = %s
            ORDER BY created_at LIMIT 1
        """, (ioc_value,))
        row = cur.fetchone()
        if not row:
            cur.close()
            return {"error": "IOC value not found"}
        ioc_value, ioc_type = row["ioc_value"], row["ioc_type"]

    cur.execute("""
        SELECT i.id::text, i.confidence, i.corroborated_confidence,
               i.decayed_confidence, i.is_active, i.threat_type, i.tags,
               i.first_seen, i.last_seen, i.created_at,
               s.name AS source
        FROM iocs i JOIN sources s ON s.id = i.source_id
        WHERE i.ioc_value = %s AND i.ioc_type = %s
        ORDER BY s.name
    """, (ioc_value, ioc_type))
    sightings = cur.fetchall()
    cur.close()

    now = datetime.now(timezone.utc)

    # ── Step 1: per-source weights ────────────────────────────────────────────
    vouchers, scores, weights = [], [], []
    for s in sightings:
        rel      = get_reliability(s["source"])
        rel_used = rel if rel > 0 else 0.50
        d_ago    = days_since(s["last_seen"], now) or 0.0
        rf       = recency_factor(d_ago)
        w        = vendor_weight(rel_used, d_ago)
        score    = int(s["confidence"] or 50)
        scores.append(score)
        weights.append(w)
        vouchers.append({
            "source":            s["source"],
            "vendor_score":      score,
            "reliability":       round(rel_used, 2),
            "reliability_known": rel > 0,
            "days_since_seen":   round(d_ago, 1),
            "recency_factor":    round(rf, 3),
            "effective_weight":  round(w, 3),
            "last_seen":         str(s["last_seen"]) if s["last_seen"] else None,
        })

    # ── Steps 2–4: weighted avg + corroboration ──────────────────────────────
    total_w      = sum(weights) or 1.0
    weighted_avg = sum(sc * w for sc, w in zip(scores, weights)) / total_w
    corr_adj     = calculate_multi_vendor_corroboration(scores) if len(scores) > 1 else 0
    aggregated   = int(max(0, min(100, round(weighted_avg + corr_adj))))

    # ── Decay lifecycle ───────────────────────────────────────────────────────
    rule = DECAY_RULES.get(ioc_type, DEFAULT_DECAY_RULE)
    first_seen = min((s["first_seen"] for s in sightings if s["first_seen"]),
                     default=None)
    days_alive = days_since(first_seen, now) if first_seen else 0.0
    current    = apply_time_decay(aggregated, first_seen, ioc_type, now)
    decay_lost = aggregated - current

    revoke_day = days_until_revoke(aggregated, ioc_type)
    revoke_date = half_date = None
    if first_seen:
        fs = first_seen if first_seen.tzinfo else first_seen.replace(tzinfo=timezone.utc)
        if revoke_day is not None:
            revoke_date = (fs + timedelta(days=revoke_day)).date().isoformat()
        # find half-life day by scan
        for day in range(rule["lifetime"] + 1):
            if apply_time_decay(aggregated, fs, ioc_type,
                                fs + timedelta(days=day)) <= aggregated / 2:
                half_date = (fs + timedelta(days=day)).date().isoformat()
                break

    return {
        "ioc_value": ioc_value,
        "ioc_type":  ioc_type,
        "threat_type": sightings[0]["threat_type"] if sightings else None,
        "verdict": {
            "current_score":   current,
            "is_revoked":      is_revoked(current, ioc_type),
            "is_active":       any(s["is_active"] for s in sightings),
            "severity": ("CRITICAL" if current >= 90 else
                         "HIGH"     if current >= 75 else
                         "MEDIUM"   if current >= 50 else
                         "LOW"      if current >= rule["revoke_at"] else
                         "REVOKED"),
        },
        "sources": {
            "count":    len(vouchers),
            "vouchers": vouchers,
        },
        "aggregation": {
            "weighted_average":     round(weighted_avg, 1),
            "corroboration_adjust": corr_adj,
            "aggregated_score":     aggregated,
            "formula": "clamp(Σ(score×reliability×recency)/Σ(weights) + corroboration, 0, 100)",
        },
        "decay": {
            "rule": {"ioc_type": ioc_type, **rule},
            "first_seen":        str(first_seen) if first_seen else None,
            "days_alive":        round(days_alive or 0.0, 1),
            "points_lost":       decay_lost,
            "half_life_date":    half_date,
            "revoke_day":        revoke_day,
            "revoke_date":       revoke_date,
            "formula": (f"score = {aggregated} × (1 − (day/{rule['lifetime']})"
                        f"^(1/(3.0×{rule['decay_pound']})))"),
        },
    }
