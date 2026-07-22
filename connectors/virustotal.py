"""
VirusTotal Connector
Queries VirusTotal API v3 for file/URL/IP/domain reports.
Requires a free or paid VirusTotal API key.
Get one free at: https://www.virustotal.com/gui/join-us
"""

import json
import ssl
import time
import urllib.request
from datetime import datetime, timezone

import stix2

from scoring import vt_detection_rate

VT_API_URL = "https://www.virustotal.com/api/v3"

IDENTITY = stix2.Identity(
    name="VirusTotal",
    identity_class="organization",
    description="VirusTotal — Analyze suspicious files, domains, IPs and URLs.",
)

# Sample IOCs to scan — customize or feed dynamically
SAMPLE_IOCS = [
    {"value": "http://malware.wicar.org/data/eicar.com",    "type": "url"},
    {"value": "9999f00a89c98e2c24f9d87f33c89bae",           "type": "file"},
    {"value": "185.220.101.45",                             "type": "ip"},
    {"value": "malware.testing.google.test",                "type": "domain"},
]


def vt_get(endpoint: str, api_key: str) -> dict:
    """Make a GET request to VirusTotal API."""
    url = f"{VT_API_URL}/{endpoint}"
    req = urllib.request.Request(url)
    req.add_header("x-apikey", api_key)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        print(f"  [VT] HTTP {e.code} for {endpoint}")
        return {}
    except Exception as e:
        print(f"  [VT] Error: {e}")
        return {}


def get_ioc_type_endpoint(ioc_type: str, value: str) -> str:
    """Map IOC type to VT API endpoint."""
    mapping = {
        "file":      f"files/{value}",
        "url":       f"urls/{value}",
        "ip":        f"ip_addresses/{value}",
        "domain":    f"domains/{value}",
        "md5_hash":  f"files/{value}",
        "sha256_hash": f"files/{value}",
    }
    return mapping.get(ioc_type, "")


def save_vt_report(conn, source_id, ioc_id, data: dict, resource_type: str):
    """Save VT scan report to DB."""
    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    cur = conn.cursor()
    cur.execute("""
        INSERT INTO virustotal_reports
            (ioc_id, resource_type, malicious_count, harmless_count,
             suspicious_count, undetected_count, total_engines, scan_date)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT DO NOTHING
        RETURNING id
    """, (
        ioc_id, resource_type,
        stats.get("malicious", 0),
        stats.get("harmless", 0),
        stats.get("suspicious", 0),
        stats.get("undetected", 0),
        sum(stats.values()),
        datetime.now(timezone.utc),
    ))
    row = cur.fetchone()
    cur.close()

    if not row:
        return

    report_id = row[0]

    # Save per-engine results
    engine_results = attrs.get("last_analysis_results", {})
    cur = conn.cursor()
    for engine_name, result in engine_results.items():
        try:
            cur.execute("""
                INSERT INTO virustotal_engines
                    (report_id, engine_name, category, result, engine_version)
                VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
            """, (
                report_id, engine_name,
                result.get("category"),
                result.get("result"),
                result.get("engine_version"),
            ))
        except Exception:
            continue
    cur.close()

    # Save file metadata if it's a file
    if resource_type == "file":
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO virustotal_file_meta
                (report_id, md5, sha1, sha256, file_type, file_size, magic, names)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING
        """, (
            report_id,
            attrs.get("md5"),
            attrs.get("sha1"),
            attrs.get("sha256"),
            attrs.get("type_description"),
            attrs.get("size"),
            attrs.get("magic"),
            attrs.get("names"),
        ))
        cur.close()

    conn.commit()


def run_virustotal(conn, get_source_id, upsert_ioc, upsert_malware, link_ioc_malware, update_source_run, api_key: str) -> int:
    print("\n[VirusTotal] Starting...")

    if not api_key or api_key == "your_virustotal_api_key":
        print("[VirusTotal] No API key set — skipping.")
        print("             Get a free key at: https://www.virustotal.com/gui/join-us")
        return 0

    source_id = get_source_id(conn, "VirusTotal")
    processed = 0

    for item in SAMPLE_IOCS:
        value     = item["value"]
        ioc_type  = item["type"]
        endpoint  = get_ioc_type_endpoint(ioc_type, value)

        if not endpoint:
            continue

        print(f"  [VT] Scanning {ioc_type}: {value[:60]}...")
        data = vt_get(endpoint, api_key)

        if not data or "data" not in data:
            print(f"  [VT] No data returned for {value}")
            continue

        attrs = data["data"].get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        # ── Confidence via detection-rate formula ──────────────
        # Old: min(malicious * 5, 100)  — linear, inflated at low counts
        # New: sigmoid on detection ratio, with noise floor for <3 hits
        suspicious = stats.get("suspicious", 0)
        total_engines = sum(stats.values())
        confidence = vt_detection_rate(malicious, total_engines, suspicious)
        # ──────────────────────────────────────────────────────

        # Map to our ioc_type
        db_ioc_type = ioc_type
        if ioc_type == "file":
            db_ioc_type = "sha256_hash"
            value = attrs.get("sha256", value)
        elif ioc_type == "ip":
            db_ioc_type = "ip:port"

        ioc_id = upsert_ioc(
            conn, source_id,
            ioc_value  = value,
            ioc_type   = db_ioc_type,
            confidence = confidence,
            is_active  = malicious > 0,
            tags       = ["virustotal"],
        )

        # Link malware family from popular threat name
        threat_name = attrs.get("popular_threat_classification", {}).get("popular_threat_name")
        if threat_name:
            malware_id = upsert_malware(conn, threat_name)
            if malware_id:
                link_ioc_malware(conn, ioc_id, malware_id, min(malicious * 5, 100))

        save_vt_report(conn, source_id, ioc_id, data["data"], ioc_type)
        processed += 1

        # Respect VT rate limit — 4 requests/min on free tier
        time.sleep(15)

    update_source_run(conn, source_id)
    print(f"[VirusTotal] Done — {processed} reports.")
    return processed
