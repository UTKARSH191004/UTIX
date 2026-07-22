"""
UTIX — Flask API Server
Connects the threat-intel-dashboard frontend to PostgreSQL.
Run: python api.py
Then open: http://localhost:5000
"""

from flask import Flask, jsonify, send_from_directory, request, Response
import threading
from flask_cors import CORS
import psycopg2
from psycopg2.extras import RealDictCursor
import os

from scoring import misp_decay_score, DECAY_RULES, DEFAULT_DECAY_RULE
from config import DB_CONFIG, API_AUTH_KEY, API_HOST, API_PORT, API_DEBUG, \
                   EXPORT_MIN_CONFIDENCE, EXPORT_MAX_ITEMS
from provenance import build_provenance_card
from exports import EXPORTERS
from logmatch import run_match_job
from corroborate import recompute_corroboration

app = Flask(__name__, static_folder=".")
CORS(app)

def get_db():
    return psycopg2.connect(**DB_CONFIG, cursor_factory=RealDictCursor)


# ── Optional API-key auth ─────────────────────────────────────
# Set UTIX_API_KEY in the environment / .env to enable.
_AUTH_EXEMPT = {"/", "/actions", "/api/health"}

@app.before_request
def _require_api_key():
    if not API_AUTH_KEY:
        return None                       # auth disabled
    if request.path in _AUTH_EXEMPT or not request.path.startswith("/api"):
        return None
    supplied = request.headers.get("X-API-Key") or request.args.get("api_key")
    if supplied != API_AUTH_KEY:
        return jsonify({"error": "unauthorized — missing or bad X-API-Key"}), 401
    return None


# ── Serve the dashboard HTML ──────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(".", "threat-intel-dashboard.html")


# ── /api/stats — KPI numbers ─────────────────────────────────
@app.route("/api/stats")
def stats():
    try:
        conn = get_db()
        cur = conn.cursor()

        cur.execute("SELECT COUNT(*) AS total FROM iocs")
        total = cur.fetchone()["total"]

        cur.execute("SELECT COUNT(*) AS active FROM iocs WHERE is_active = TRUE")
        active = cur.fetchone()["active"]

        cur.execute("SELECT COUNT(*) AS families FROM malware_families")
        families = cur.fetchone()["families"]

        cur.execute("SELECT COUNT(*) AS high_conf FROM iocs WHERE confidence >= 80")
        high_conf = cur.fetchone()["high_conf"]

        cur.close(); conn.close()
        return jsonify({
            "total_iocs":       int(total),
            "active_threats":   int(active),
            "malware_families": int(families),
            "high_confidence":  int(high_conf),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/iocs — recent IOCs ───────────────────────────────────
@app.route("/api/iocs")
def iocs():
    limit       = request.args.get("limit",    100, type=int)
    offset      = request.args.get("offset",     0, type=int)
    ioc_type    = request.args.get("type",      "")
    source_name = request.args.get("source",    "")
    active      = request.args.get("active",    "")
    search      = request.args.get("search",    "")
    sort_by     = request.args.get("sort", "first_seen")

    filters = []
    params  = []

    if ioc_type:
        filters.append("i.ioc_type = %s"); params.append(ioc_type)
    if source_name:
        filters.append("s.name = %s"); params.append(source_name)
    if active == "true":
        filters.append("i.is_active = TRUE")
    elif active == "false":
        filters.append("i.is_active = FALSE")
    if search:
        filters.append("i.ioc_value ILIKE %s"); params.append(f"%{search}%")
    where = ("WHERE " + " AND ".join(filters)) if filters else ""

    # Whitelist sort columns to prevent SQL injection
    order_col = {
        "confidence":  "i.confidence DESC NULLS LAST",
        "first_seen":  "i.first_seen DESC NULLS LAST",
    }.get(sort_by, "i.first_seen DESC NULLS LAST")

    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute(f"""
            SELECT i.id, i.ioc_value, i.ioc_type, i.threat_type,
                   i.confidence, i.decayed_confidence,
                   i.is_active, i.tags,
                   i.first_seen, i.last_seen, s.name AS source
            FROM iocs i
            JOIN sources s ON s.id = i.source_id
            {where}
            ORDER BY {order_col}
            LIMIT %s OFFSET %s
        """, params + [limit, offset])
        rows = cur.fetchall()

        cur.execute(f"SELECT COUNT(*) AS cnt FROM iocs i JOIN sources s ON s.id=i.source_id {where}", params)
        total = cur.fetchone()["cnt"]

        cur.close(); conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["first_seen"]          = str(d["first_seen"]) if d["first_seen"] else None
            d["last_seen"]           = str(d["last_seen"])  if d["last_seen"]  else None
            d["id"]                  = str(d["id"])
            d["decayed_confidence"] = int(d["decayed_confidence"]) if d["decayed_confidence"] is not None else d["confidence"]
            result.append(d)
        return jsonify({"iocs": result, "total": int(total)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/sources — connector status ──────────────────────────
@app.route("/api/sources")
def sources():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT s.id, s.name, s.type, s.status, s.last_run, s.run_count,
                   COUNT(i.id) AS ioc_count
            FROM sources s
            LEFT JOIN iocs i ON i.source_id = s.id
            GROUP BY s.id
            ORDER BY s.name
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["id"]       = str(d["id"])
            d["last_run"] = str(d["last_run"]) if d["last_run"] else "Never"
            d["ioc_count"]= int(d["ioc_count"])
            result.append(d)
        return jsonify({"sources": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/malware — malware families ──────────────────────────
@app.route("/api/malware")
def malware():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT mf.name, COUNT(im.ioc_id) AS ioc_count
            FROM malware_families mf
            LEFT JOIN ioc_malware im ON im.malware_id = mf.id
            GROUP BY mf.name
            ORDER BY ioc_count DESC
            LIMIT 50
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        return jsonify({"families": [dict(r) for r in rows]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/ioc-types — breakdown by type ───────────────────────
@app.route("/api/ioc-types")
def ioc_types():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT ioc_type, COUNT(*) AS count
            FROM iocs
            GROUP BY ioc_type
            ORDER BY count DESC
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        return jsonify({"types": [dict(r) for r in rows]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/feodo — active C2 IPs ───────────────────────────────
@app.route("/api/feodo")
def feodo():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT i.ioc_value, f.ip_address, f.port,
                   f.malware_family, f.is_active, f.first_seen
            FROM abusech_feodo f
            JOIN iocs i ON i.id = f.ioc_id
            WHERE f.is_active = TRUE
            ORDER BY f.first_seen DESC NULLS LAST
            LIMIT 100
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["first_seen"] = str(d["first_seen"]) if d["first_seen"] else None
            result.append(d)
        return jsonify({"feodo": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/run-history — source run log ────────────────────────
@app.route("/api/run-history")
def run_history():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT name, type, last_run, run_count, status
            FROM sources
            ORDER BY last_run DESC NULLS LAST
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["last_run"] = str(d["last_run"]) if d["last_run"] else "Never"
            result.append(d)
        return jsonify({"history": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/checkpoints — ingestion checkpoint status ───────────
@app.route("/api/checkpoints")
def checkpoints():
    try:
        conn = get_db()
        cur  = conn.cursor()
        cur.execute("""
            SELECT checkpoint_key, checkpoint_value,
                   total_runs, total_processed,
                   last_updated
            FROM ingestion_checkpoints
            ORDER BY checkpoint_key
        """)
        rows = cur.fetchall()
        cur.close(); conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["checkpoint_value"] = str(d["checkpoint_value"]) if d["checkpoint_value"] else None
            d["last_updated"]     = str(d["last_updated"])     if d["last_updated"]     else None
            d["total_processed"]  = int(d["total_processed"])
            d["total_runs"]       = int(d["total_runs"])
            result.append(d)
        return jsonify({"checkpoints": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500



# ── /api/decay-simulate — IOC Decay Simulator ────────────────
@app.route("/api/decay-simulate", methods=["GET", "POST"])
def decay_simulate():
    """
    Simulate the MISP decay curve for an IOC.

    Accepts GET params or POST JSON:
        ioc_value   : string  (optional — for DB lookup)
        ioc_type    : string  (ip:port | domain | url | sha256_hash | md5_hash | sha1_hash | ssl_fingerprint)
        confidence  : int     0–100 (initial score)
        days_total  : int     how many days to simulate (default = lifetime of ioc_type)

    Returns day-by-day score timeline + key milestones.
    """
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
    else:
        data = request.args

    ioc_value  = data.get("ioc_value", "")
    ioc_type   = data.get("ioc_type", "ip:port")
    confidence = int(data.get("confidence", 80))
    confidence = max(0, min(100, confidence))

    rule = DECAY_RULES.get(ioc_type, DEFAULT_DECAY_RULE)

    lifetime    = rule["lifetime"]
    decay_pound = rule["decay_pound"]
    revoke_at   = rule["revoke_at"]
    days_total  = int(data.get("days_total", lifetime))

    # Build day-by-day timeline
    timeline = []
    revoke_day = None
    half_day   = None

    for day in range(days_total + 1):
        score = round(misp_decay_score(confidence, day, lifetime, decay_pound), 1)
        timeline.append({"day": day, "score": score})

        if revoke_day is None and score < revoke_at:
            revoke_day = day
        if half_day is None and score <= confidence / 2:
            half_day = day

    # Milestone days for chart annotations
    milestones = {
        "created":     {"day": 0,         "score": confidence, "label": "IOC Created"},
        "half_life":   {"day": half_day,   "score": round(confidence / 2), "label": "50% Confidence"},
        "revoked":     {"day": revoke_day, "score": revoke_at, "label": "Auto-Revoked"},
        "expired":     {"day": lifetime,   "score": 0,         "label": "Lifetime Ended"},
    }

    # If IOC value provided — try to look it up in DB for real data
    db_ioc = None
    if ioc_value:
        try:
            conn = get_db()
            cur  = conn.cursor()
            cur.execute("""
                SELECT i.ioc_value, i.ioc_type, i.confidence,
                       i.decayed_confidence, i.is_active,
                       i.first_seen, i.last_seen,
                       s.name AS source
                FROM iocs i
                JOIN sources s ON s.id = i.source_id
                WHERE i.ioc_value ILIKE %s
                LIMIT 1
            """, (f"%{ioc_value}%",))
            row = cur.fetchone()
            if row:
                db_ioc = dict(row)
                db_ioc["first_seen"] = str(db_ioc["first_seen"]) if db_ioc["first_seen"] else None
                db_ioc["last_seen"]  = str(db_ioc["last_seen"])  if db_ioc["last_seen"]  else None
            cur.close(); conn.close()
        except Exception:
            pass

    return jsonify({
        "ioc_type":    ioc_type,
        "confidence":  confidence,
        "lifetime":    lifetime,
        "decay_pound": decay_pound,
        "revoke_at":   revoke_at,
        "revoke_day":  revoke_day,
        "half_day":    half_day,
        "timeline":    timeline,
        "milestones":  milestones,
        "db_ioc":      db_ioc,
        "formula":     f"score = {confidence} × (1 − (day/{lifetime})^(1/(3.0×{decay_pound})))",
    })

# ══════════════════════════════════════════════════════════════
#  UTIX v2 — Provenance, Exports, Local Matching, Corroboration
# ══════════════════════════════════════════════════════════════

# ── Actions & Intel page ──────────────────────────────────────
@app.route("/actions")
def actions_page():
    return send_from_directory(".", "actions.html")


# ── Pillar 1: Score Provenance Card ───────────────────────────
@app.route("/api/provenance")
def provenance():
    """
    Explain WHY an IOC's score is what it is.
      /api/provenance?value=<exact ioc value>
      /api/provenance?id=<ioc uuid>
    """
    value = request.args.get("value", "").strip()
    ioc_id = request.args.get("id", "").strip()
    if not value and not ioc_id:
        return jsonify({"error": "provide ?value= or ?id="}), 400
    try:
        conn = get_db()
        card = build_provenance_card(conn,
                                     ioc_value=value or None,
                                     ioc_id=ioc_id or None)
        conn.close()
        status = 404 if "error" in card else 200
        return jsonify(card), status
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Pillar 2: Self-cleaning exports ───────────────────────────
@app.route("/api/export/<fmt>")
def export(fmt):
    """
    Self-cleaning intelligence exports.  Formats:
      edl-ip | edl-domain | edl-url | suricata | snort | sigma | stix
    Params:
      min_confidence (default from config)   limit (default from config)
    Point your firewall/IDS at this URL — decayed IOCs drop out on
    their own.
    """
    exporter = EXPORTERS.get(fmt)
    if not exporter:
        return jsonify({"error": f"unknown format '{fmt}'",
                        "available": sorted(EXPORTERS)}), 400
    min_conf = request.args.get("min_confidence",
                                EXPORT_MIN_CONFIDENCE, type=int)
    limit    = min(request.args.get("limit", EXPORT_MAX_ITEMS, type=int),
                   EXPORT_MAX_ITEMS)
    try:
        conn = get_db()
        mimetype, body = exporter(conn, min_conf, limit)
        conn.close()
        ext = {"text/plain": "txt", "text/yaml": "yml",
               "application/json": "json"}.get(mimetype, "txt")
        return Response(
            body, mimetype=mimetype,
            headers={"Content-Disposition":
                     f'inline; filename="utix-{fmt}.{ext}"'})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Pillar 3: Local relevance matching ────────────────────────
@app.route("/api/match", methods=["POST"])
def match_logs():
    """
    Cross-match YOUR logs against the IOC database.
    Accepts either:
      • multipart file upload (field name 'file'), or
      • JSON: {"text": "...", "label": "dns.log"}
    Returns extracted-observable count and all IOC hits.
    """
    label, text = "pasted text", ""
    if "file" in request.files:
        f = request.files["file"]
        label = f.filename or "upload"
        text = f.read(20 * 1024 * 1024).decode("utf-8", errors="replace")
    else:
        data = request.get_json(silent=True) or {}
        text = data.get("text", "")
        label = data.get("label", label)
    if not text.strip():
        return jsonify({"error": "no log text provided"}), 400
    try:
        conn = get_db()
        result = run_match_job(conn, text, label)
        conn.close()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/matches")
def recent_matches():
    """Recent local-match jobs + hit details (audit trail)."""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            SELECT id::text, label, total_lines, observables, hits,
                   created_at::text
            FROM match_jobs ORDER BY created_at DESC LIMIT 20
        """)
        jobs = [dict(r) for r in cur.fetchall()]
        cur.execute("""
            SELECT lm.observable, lm.observable_type, lm.line_number,
                   lm.line_sample, lm.matched_at::text,
                   i.ioc_value, i.ioc_type, i.threat_type,
                   COALESCE(i.decayed_confidence, i.confidence) AS live_confidence,
                   s.name AS source
            FROM local_matches lm
            JOIN iocs i ON i.id = lm.ioc_id
            JOIN sources s ON s.id = i.source_id
            ORDER BY lm.matched_at DESC LIMIT 200
        """)
        hits = [dict(r) for r in cur.fetchall()]
        cur.close(); conn.close()
        return jsonify({"jobs": jobs, "hits": hits})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Cross-source corroboration recompute ──────────────────────
@app.route("/api/recompute-corroboration", methods=["POST"])
def recompute():
    """Recompute multi-source corroborated + decayed scores now."""
    multi_only = (request.args.get("multi", "false").lower() == "true")
    try:
        conn = get_db()
        stats = recompute_corroboration(conn, multi_only=multi_only,
                                        verbose=False)
        conn.close()
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Unified (deduplicated) IOC listing ────────────────────────
@app.route("/api/iocs-unified")
def iocs_unified():
    """One row per (ioc_value, ioc_type) with all vouching sources."""
    limit  = request.args.get("limit", 100, type=int)
    offset = request.args.get("offset", 0, type=int)
    multi  = request.args.get("multi_source", "")
    try:
        conn = get_db()
        cur = conn.cursor()
        where = "WHERE source_count > 1" if multi == "true" else ""
        cur.execute(f"""
            SELECT ioc_value, ioc_type, source_count, sources,
                   max_confidence, corroborated_confidence,
                   decayed_confidence, is_active,
                   first_seen::text, last_seen::text
            FROM v_ioc_unified
            {where}
            ORDER BY source_count DESC, decayed_confidence DESC NULLS LAST
            LIMIT %s OFFSET %s
        """, (limit, offset))
        rows = [dict(r) for r in cur.fetchall()]
        cur.close(); conn.close()
        return jsonify({"iocs": rows})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── /api/health ───────────────────────────────────────────────
@app.route("/api/health")
def health():
    try:
        conn = get_db()
        conn.close()
        return jsonify({"status": "ok", "db": "connected"})
    except Exception as e:
        return jsonify({"status": "error", "db": str(e)}), 500


if __name__ == "__main__":
    print("\n" + "="*50)
    print("  UTIX - Threat Intelligence API Server")
    print("="*50)
    print(f"  Dashboard -> http://localhost:{API_PORT}")
    print(f"  Actions   -> http://localhost:{API_PORT}/actions")
    print(f"  API docs  -> http://localhost:{API_PORT}/api/stats")
    if API_AUTH_KEY:
        print("  Auth      -> X-API-Key required on /api/*")
    print("="*50 + "\n")
    app.run(debug=API_DEBUG, host=API_HOST, port=API_PORT)