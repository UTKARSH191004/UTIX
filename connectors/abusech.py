"""
abuse.ch Connector  (checkpoint-enabled)
========================================
Fetches from URLhaus, MalwareBazaar, Feodo Tracker and SSLBL feeds.

Checkpoint strategy per feed
-----------------------------
  urlhaus       : timestamp — skip rows whose date_added ≤ last checkpoint
  malwarebazaar : timestamp — skip samples whose first_seen ≤ last checkpoint
  feodo         : timestamp — skip rows whose first_seen ≤ last checkpoint
  sslbl         : timestamp — skip rows whose date_added ≤ last checkpoint

On the very first run (no checkpoint) all available records are ingested.
"""

import csv
import io
import json
import ssl
import urllib.request
import urllib.parse
import zipfile
from datetime import datetime, timezone

import stix2

from scoring import binary_vendor_confidence, normalize_direct_score

from checkpoint import CheckpointManager

FEEDS = {
    "urlhaus":       "https://urlhaus.abuse.ch/downloads/csv_recent/",
    "malwarebazaar": "https://mb-api.abuse.ch/api/v1/",
    "feodo":         "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "sslbl":         "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
}

IDENTITY = stix2.Identity(
    name="abuse.ch",
    identity_class="organization",
    description="abuse.ch — fighting malware for non-profit.",
)


def fetch_url(url):
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(url, context=ctx, timeout=30) as r:
        return r.read()


def clean(val: str) -> str:
    return val.strip().strip('"').strip()


def _parse_dt(s: str, fmt: str = "%Y-%m-%d %H:%M:%S") -> "datetime | None":
    """Parse a datetime string; returns a UTC-aware datetime or None."""
    try:
        dt = datetime.strptime(s, fmt)
        return dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


# ── URLhaus ───────────────────────────────────────────────────
def run_urlhaus(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware):
    ckpt = CheckpointManager(conn, "abusech:urlhaus")
    since = ckpt.get_timestamp()

    if since:
        print(f"[abuse.ch / URLhaus] Resuming from {since.isoformat()} ...")
    else:
        print("[abuse.ch / URLhaus] First run — fetching all available records ...")

    try:
        data = fetch_url(FEEDS["urlhaus"])
    except Exception as e:
        print(f"[abuse.ch / URLhaus] Fetch failed: {e}")
        return 0

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            csv_data = z.read(z.namelist()[0])
    except Exception:
        csv_data = data

    lines = [
        l for l in csv_data.decode("utf-8").splitlines()
        if not l.startswith("#") and l.strip()
    ]

    processed = 0
    skipped = 0
    latest_seen: "datetime | None" = since  # will advance as we process rows

    for row in csv.reader(lines):
        if len(row) < 8:
            continue
        try:
            url_id, date_added, url, url_status, last_online, threat, tags_raw, urlhaus_link = (
                clean(row[0]), clean(row[1]), clean(row[2]), clean(row[3]),
                clean(row[4]), clean(row[5]), clean(row[6]), clean(row[7])
            )
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
            date_added_dt = _parse_dt(date_added)

            # ── Checkpoint filter ──────────────────────────────
            if since and date_added_dt and date_added_dt <= since:
                skipped += 1
                continue
            # ──────────────────────────────────────────────────

            ioc_id = upsert_ioc(
                conn, source_id,
                ioc_value   = url,
                ioc_type    = "url",
                threat_type = threat,
                confidence  = normalize_direct_score("yes"),
                is_active   = (url_status == "online"),
                tags        = tags or None,
                first_seen  = date_added_dt,
            )

            cur = conn.cursor()
            cur.execute("""
                INSERT INTO abusech_urlhaus (ioc_id, url_status, threat, date_added)
                VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING
            """, (ioc_id, url_status, threat, date_added_dt))
            cur.close()
            processed += 1

            # Track the most recent timestamp we've processed
            if date_added_dt and (latest_seen is None or date_added_dt > latest_seen):
                latest_seen = date_added_dt

        except Exception:
            continue

    conn.commit()

    # ── Save checkpoint ────────────────────────────────────────
    if latest_seen and (since is None or latest_seen > since):
        ckpt.save_timestamp(latest_seen, rows_processed=processed)

    print(f"[abuse.ch / URLhaus] Done — {processed} new URLs (skipped {skipped} already seen).")
    return processed


# ── MalwareBazaar ─────────────────────────────────────────────
def run_malwarebazaar(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware):
    ckpt = CheckpointManager(conn, "abusech:malwarebazaar")
    since = ckpt.get_timestamp()

    if since:
        print(f"[abuse.ch / MalwareBazaar] Resuming from {since.isoformat()} ...")
    else:
        print("[abuse.ch / MalwareBazaar] First run — fetching recent samples ...")

    try:
        post_data = urllib.parse.urlencode({"query": "get_recent", "selector": "100"}).encode()
        req = urllib.request.Request(FEEDS["malwarebazaar"], data=post_data, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            result = json.loads(r.read())
    except Exception as e:
        print(f"[abuse.ch / MalwareBazaar] Fetch failed: {e}")
        return 0

    if result.get("query_status") != "ok":
        print(f"[abuse.ch / MalwareBazaar] API error: {result.get('query_status')}")
        return 0

    processed = 0
    skipped = 0
    latest_seen: "datetime | None" = since

    for sample in result.get("data", []):
        try:
            sha256   = sample.get("sha256_hash", "")
            md5      = sample.get("md5_hash", "")
            sha1     = sample.get("sha1_hash", "")
            family   = sample.get("signature") or ""
            tags     = sample.get("tags") or []
            reporter = sample.get("reporter", "")
            first_seen = _parse_dt(sample.get("first_seen", ""))

            # ── Checkpoint filter ──────────────────────────────
            if since and first_seen and first_seen <= since:
                skipped += 1
                continue
            # ──────────────────────────────────────────────────

            mb_conf = binary_vendor_confidence("malwarebazaar")
            ioc_id = upsert_ioc(
                conn, source_id,
                ioc_value  = sha256,
                ioc_type   = "sha256_hash",
                confidence = mb_conf,
                reporter   = reporter,
                tags       = tags or None,
                first_seen = first_seen,
            )

            malware_id = upsert_malware(conn, family)
            if malware_id:
                link_ioc_malware(conn, ioc_id, malware_id, mb_conf)

            cur = conn.cursor()
            cur.execute("""
                INSERT INTO abusech_malwarebazaar
                    (ioc_id, sha256, sha1, md5, file_type, file_size,
                     mime_type, malware_family, reporter, first_seen)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
            """, (ioc_id, sha256, sha1, md5,
                  sample.get("file_type"), sample.get("file_size"),
                  sample.get("mime_type"), family, reporter, first_seen))
            cur.close()
            processed += 1

            if first_seen and (latest_seen is None or first_seen > latest_seen):
                latest_seen = first_seen

        except Exception:
            continue

    conn.commit()

    if latest_seen and (since is None or latest_seen > since):
        ckpt.save_timestamp(latest_seen, rows_processed=processed)

    print(f"[abuse.ch / MalwareBazaar] Done — {processed} new samples (skipped {skipped}).")
    return processed


# ── Feodo Tracker ─────────────────────────────────────────────
def run_feodo(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware):
    ckpt = CheckpointManager(conn, "abusech:feodo")
    since = ckpt.get_timestamp()

    if since:
        print(f"[abuse.ch / Feodo Tracker] Resuming from {since.isoformat()} ...")
    else:
        print("[abuse.ch / Feodo Tracker] First run — fetching all C2 IPs ...")

    try:
        data = fetch_url(FEEDS["feodo"])
    except Exception as e:
        print(f"[abuse.ch / Feodo Tracker] Fetch failed: {e}")
        return 0

    lines = [
        l for l in data.decode("utf-8").splitlines()
        if not l.startswith("#") and l.strip()
    ]

    processed = 0
    skipped = 0
    latest_seen: "datetime | None" = since

    for row in csv.reader(lines):
        if len(row) < 6:
            continue
        try:
            first_seen_str, dst_ip, dst_port, _, family, _ = (
                clean(row[0]), clean(row[1]), clean(row[2]),
                clean(row[3]), clean(row[4]), clean(row[5])
            )
            ioc_val = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
            first_seen = _parse_dt(first_seen_str)

            # ── Checkpoint filter ──────────────────────────────
            if since and first_seen and first_seen <= since:
                skipped += 1
                continue
            # ──────────────────────────────────────────────────

            feodo_conf = binary_vendor_confidence("feodo tracker")
            ioc_id = upsert_ioc(
                conn, source_id,
                ioc_value   = ioc_val,
                ioc_type    = "ip:port",
                threat_type = "botnet_cc",
                confidence  = feodo_conf,
                is_active   = True,
                first_seen  = first_seen,
            )

            malware_id = upsert_malware(conn, family)
            if malware_id:
                link_ioc_malware(conn, ioc_id, malware_id, feodo_conf)

            cur = conn.cursor()
            cur.execute("""
                INSERT INTO abusech_feodo
                    (ioc_id, ip_address, port, malware_family, is_active, first_seen)
                VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
            """, (ioc_id, dst_ip, int(dst_port) if dst_port.isdigit() else None,
                  family, True, first_seen))
            cur.close()
            processed += 1

            if first_seen and (latest_seen is None or first_seen > latest_seen):
                latest_seen = first_seen

        except Exception:
            continue

    conn.commit()

    if latest_seen and (since is None or latest_seen > since):
        ckpt.save_timestamp(latest_seen, rows_processed=processed)

    print(f"[abuse.ch / Feodo Tracker] Done — {processed} new C2 IPs (skipped {skipped}).")
    return processed


# ── SSLBL ─────────────────────────────────────────────────────
def run_sslbl(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware):
    ckpt = CheckpointManager(conn, "abusech:sslbl")
    since = ckpt.get_timestamp()

    if since:
        print(f"[abuse.ch / SSLBL] Resuming from {since.isoformat()} ...")
    else:
        print("[abuse.ch / SSLBL] First run — fetching full SSL blacklist ...")

    try:
        data = fetch_url(FEEDS["sslbl"])
    except Exception as e:
        print(f"[abuse.ch / SSLBL] Fetch failed: {e}")
        return 0

    lines = [
        l for l in data.decode("utf-8").splitlines()
        if not l.startswith("#") and l.strip()
    ]

    processed = 0
    skipped = 0
    latest_seen: "datetime | None" = since

    for row in csv.reader(lines):
        if len(row) < 3:
            continue
        try:
            date_added_str, fingerprint, reason = clean(row[0]), clean(row[1]), clean(row[2])
            family = clean(row[3]) if len(row) > 3 else ""
            date_added = _parse_dt(date_added_str)

            # ── Checkpoint filter ──────────────────────────────
            if since and date_added and date_added <= since:
                skipped += 1
                continue
            # ──────────────────────────────────────────────────

            sslbl_conf = binary_vendor_confidence("sslbl", reliability=0.85)
            ioc_id = upsert_ioc(
                conn, source_id,
                ioc_value   = fingerprint,
                ioc_type    = "ssl_fingerprint",
                threat_type = reason,
                confidence  = sslbl_conf,
                first_seen  = date_added,
            )

            malware_id = upsert_malware(conn, family)
            if malware_id:
                link_ioc_malware(conn, ioc_id, malware_id, sslbl_conf)

            cur = conn.cursor()
            cur.execute("""
                INSERT INTO abusech_sslbl
                    (ioc_id, ssl_fingerprint, reason, malware_family, is_listed, date_added)
                VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
            """, (ioc_id, fingerprint, reason, family, True, date_added))
            cur.close()
            processed += 1

            if date_added and (latest_seen is None or date_added > latest_seen):
                latest_seen = date_added

        except Exception:
            continue

    conn.commit()

    if latest_seen and (since is None or latest_seen > since):
        ckpt.save_timestamp(latest_seen, rows_processed=processed)

    print(f"[abuse.ch / SSLBL] Done — {processed} new SSL fingerprints (skipped {skipped}).")
    return processed


# ── Main abuse.ch runner ──────────────────────────────────────
def run_abusech(conn, get_source_id, upsert_ioc, upsert_malware, link_ioc_malware, update_source_run) -> int:
    print("\n[abuse.ch] Starting all feeds...")
    source_id = get_source_id(conn, "abuse.ch")
    total = 0
    total += run_urlhaus(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware)
    total += run_malwarebazaar(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware)
    total += run_feodo(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware)
    total += run_sslbl(conn, source_id, upsert_ioc, upsert_malware, link_ioc_malware)
    update_source_run(conn, source_id)
    print(f"[abuse.ch] All feeds done — {total} total new records.")
    return total