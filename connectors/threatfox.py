"""
ThreatFox Connector  (checkpoint-enabled)
==========================================
Fetches IOCs from ThreatFox CSV feed and stores in unified DB.

Checkpoint strategy
-------------------
  ThreatFox rows include a 'first_seen' timestamp column.
  On each run we load the feed, skip any row whose first_seen
  timestamp is at or before the saved checkpoint, and only
  process rows that are strictly newer.

  On the very first run (no checkpoint) all rows are ingested.
"""

import csv
import io
import ssl
import urllib.request
import zipfile
from datetime import datetime, timezone
from typing import Optional

import stix2
import validators

from checkpoint import CheckpointManager
from scoring import normalise_threatfox_conf

CSV_URL = "https://threatfox.abuse.ch/export/csv/recent/"

IDENTITY = stix2.Identity(
    name="ThreatFox | Abuse.ch",
    identity_class="organization",
)


def clean(val: str) -> str:
    return val.strip().strip('"').strip()


def _parse_dt(s: str, fmt: str = "%Y-%m-%d %H:%M:%S") -> "datetime | None":
    try:
        return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
    except Exception:
        return None


def parse_row(row) -> Optional[dict]:
    if len(row) < 10:
        return None

    def safe_get(i, default=""):
        try:
            return clean(row[i]) or default
        except IndexError:
            return default

    try:
        confidence_raw = safe_get(9)
        malware_printable = safe_get(7)
        if malware_printable in ("Unknown malware", "None", ""):
            malware_printable = ""
        reference = safe_get(11)
        if reference in ("None", ""):
            reference = ""

        return {
            "first_seen":        safe_get(0),
            "tf_id":             safe_get(1),
            "value":             safe_get(2),
            "type":              safe_get(3),
            "threat_type":       safe_get(4),
            "malware":           safe_get(5),
            "malware_printable": malware_printable,
            "last_seen":         safe_get(8),
            # Normalise ThreatFox discrete levels (25/50/75/100) → continuous [0,100]
            "confidence":        normalise_threatfox_conf(
                                    int(confidence_raw) if confidence_raw.isdigit() else 50
                                 ),
            "reference":         reference,
            "tags":              [clean(t) for t in safe_get(12).split(",") if clean(t) and clean(t) != "None"],
            "reporter":          safe_get(14),
        }
    except Exception:
        return None


def make_stix(ioc: dict, ioc_db_id: str):
    """Generate STIX indicator + observable for an IOC."""
    value  = ioc["value"]
    itype  = ioc["type"]
    conf   = ioc["confidence"]
    ref    = ioc["reference"]
    tags   = ioc["tags"] or ["threatfox"]

    pattern    = None
    observable = None

    if itype == "ip:port":
        ip         = value.split(":")[0]
        pattern    = f"[ipv4-addr:value = '{ip}']"
        observable = stix2.IPv4Address(value=ip, object_marking_refs=[stix2.TLP_WHITE])
    elif itype == "domain":
        pattern    = f"[domain-name:value = '{value}']"
        observable = stix2.DomainName(value=value, object_marking_refs=[stix2.TLP_WHITE])
    elif itype == "url":
        pattern    = f"[url:value = '{value}']"
        observable = stix2.URL(value=value, object_marking_refs=[stix2.TLP_WHITE])
    elif itype == "md5_hash":
        pattern    = f"[file:hashes.MD5 = '{value}']"
        observable = stix2.File(name=value, hashes={"MD5": value}, object_marking_refs=[stix2.TLP_WHITE])
    elif itype == "sha1_hash":
        pattern    = f"[file:hashes.'SHA-1' = '{value}']"
        observable = stix2.File(name=value, hashes={"SHA-1": value}, object_marking_refs=[stix2.TLP_WHITE])
    elif itype == "sha256_hash":
        pattern    = f"[file:hashes.'SHA-256' = '{value}']"
        observable = stix2.File(name=value, hashes={"SHA-256": value}, object_marking_refs=[stix2.TLP_WHITE])
    else:
        return None, None

    ext_refs = [stix2.ExternalReference(source_name="ThreatFox", url=ref)] if validators.url(ref) else []

    try:
        first_seen = datetime.strptime(ioc["first_seen"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        first_seen = datetime.now(timezone.utc)

    indicator = stix2.Indicator(
        name=value,
        indicator_types=["malicious-activity"],
        pattern_type="stix",
        pattern=pattern,
        labels=tags,
        valid_from=first_seen,
        created_by_ref=IDENTITY.id,
        object_marking_refs=[stix2.TLP_WHITE],
        confidence=conf,
        external_references=ext_refs,
    )
    return indicator, observable


def save_stix(conn, source_id, ioc_id, stix_obj):
    if not stix_obj:
        return
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO stix_objects (source_id, ioc_id, stix_id, stix_type, stix_json)
            VALUES (%s, %s, %s, %s, %s::jsonb)
            ON CONFLICT (stix_id) DO NOTHING
        """, (source_id, ioc_id, stix_obj.id, stix_obj.type, stix_obj.serialize()))
    except Exception:
        conn.rollback()
    finally:
        cur.close()


def run_threatfox(conn, get_source_id, upsert_ioc, upsert_malware, link_ioc_malware, update_source_run) -> int:
    print("\n[ThreatFox] Starting...")
    source_id = get_source_id(conn, "ThreatFox")

    # ── Checkpoint ─────────────────────────────────────────────
    ckpt = CheckpointManager(conn, "threatfox:recent")
    since = ckpt.get_timestamp()

    if since:
        print(f"[ThreatFox] Resuming from {since.isoformat()} ...")
    else:
        print("[ThreatFox] First run — ingesting all available IOCs ...")
    # ──────────────────────────────────────────────────────────

    print(f"[ThreatFox] Fetching feed from {CSV_URL}...")
    with urllib.request.urlopen(CSV_URL, context=ssl.create_default_context()) as r:
        data = r.read()

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            with z.open("full.csv") as f:
                csv_data = f.read()
    except zipfile.BadZipFile:
        csv_data = data

    lines = [l for l in csv_data.decode("utf-8").splitlines() if not l.startswith("#") and l.strip()]
    print(f"[ThreatFox] Downloaded {len(lines)} rows from feed.")

    processed = 0
    skipped_parse = 0
    skipped_ckpt = 0
    latest_seen: "datetime | None" = since

    for row in csv.reader(lines):
        ioc = parse_row(row)
        if not ioc:
            skipped_parse += 1
            continue

        first_seen_dt = _parse_dt(ioc["first_seen"])

        # ── Checkpoint filter ──────────────────────────────────
        if since and first_seen_dt and first_seen_dt <= since:
            skipped_ckpt += 1
            continue
        # ──────────────────────────────────────────────────────

        ioc_id = upsert_ioc(
            conn, source_id,
            ioc_value   = ioc["value"],
            ioc_type    = ioc["type"],
            threat_type = ioc["threat_type"],
            confidence  = ioc["confidence"],
            reporter    = ioc["reporter"],
            tags        = ioc["tags"] or None,
            first_seen  = first_seen_dt,
        )

        malware_name = ioc.get("malware_printable") or ioc.get("malware")
        malware_id   = upsert_malware(conn, malware_name)
        if malware_id:
            link_ioc_malware(conn, ioc_id, malware_id, ioc["confidence"])

        cur = conn.cursor()
        cur.execute("""
            INSERT INTO threatfox_data
                (ioc_id, tf_ioc_id, malware_printable, threat_type, reporter, reference)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT DO NOTHING
        """, (ioc_id, ioc.get("tf_id"), ioc.get("malware_printable"),
              ioc.get("threat_type"), ioc.get("reporter"), ioc.get("reference")))
        cur.close()

        indicator, observable = make_stix(ioc, ioc_id)
        save_stix(conn, source_id, ioc_id, indicator)
        save_stix(conn, source_id, ioc_id, observable)

        # Advance the high-water mark
        if first_seen_dt and (latest_seen is None or first_seen_dt > latest_seen):
            latest_seen = first_seen_dt

        processed += 1
        if processed % 500 == 0:
            conn.commit()
            print(f"[ThreatFox] Processed {processed} IOCs...")

    conn.commit()

    # ── Save checkpoint ────────────────────────────────────────
    if latest_seen and (since is None or latest_seen > since):
        ckpt.save_timestamp(latest_seen, rows_processed=processed)

    update_source_run(conn, source_id)
    print(
        f"[ThreatFox] Done — {processed} new IOCs ingested, "
        f"{skipped_ckpt} already seen (checkpoint), "
        f"{skipped_parse} unparseable rows."
    )
    return processed