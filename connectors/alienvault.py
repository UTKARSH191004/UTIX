"""
connectors/alienvault.py  —  AlienVault OTX Connector
=======================================================
Fetches threat intelligence from AlienVault Open Threat Exchange (OTX).

What it collects
-----------------
• Subscribed pulses  — IOCs from pulses you follow
• Direct pulses      — IOCs from specific pulse IDs
• IOC types mapped: IPv4 → ip:port, domain → domain,
                    URL → url, FileHash-SHA256/MD5/SHA1 → hash types

Scoring
-------
AlienVault OTX is a scored vendor (gives numeric data).
Confidence is derived from:
  - Pulse adversary_score  (0–10 scale, normalised to 0–100)
  - Pulse TLP level (WHITE/GREEN/AMBER/RED)
  - IOC type reliability

Author : UTIX Project
"""

import json
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from typing import Optional

import stix2

from scoring import binary_vendor_confidence, get_reliability

# ── AlienVault OTX API ───────────────────────────────────────────────────────
OTX_BASE_URL    = "https://otx.alienvault.com/api/v1"
OTX_SUBSCRIBED  = f"{OTX_BASE_URL}/pulses/subscribed"
OTX_PULSE_URL   = f"{OTX_BASE_URL}/pulses"

# Rate limit: OTX free tier allows ~1000 requests/hour
REQUEST_DELAY   = 1.0   # seconds between API calls

# ── IOC type mapping: OTX → UTIX ─────────────────────────────────────────────
OTX_TYPE_MAP = {
    "IPv4":              "ip:port",
    "IPv6":              "ip:port",
    "domain":            "domain",
    "hostname":          "domain",
    "URL":               "url",
    "URI":               "url",
    "FileHash-SHA256":   "sha256_hash",
    "FileHash-MD5":      "md5_hash",
    "FileHash-SHA1":     "sha1_hash",
    "CIDR":              "ip:port",
}

# ── TLP → confidence modifier ─────────────────────────────────────────────────
TLP_CONFIDENCE = {
    "WHITE":  0,    # Public — no modification
    "GREEN":  0,    # Community — no modification
    "AMBER": +5,    # Limited distribution — slightly more trusted
    "RED":   +10,   # Restricted — high-confidence private intelligence
}

# ── Threat type mapping ───────────────────────────────────────────────────────
OTX_ADVERSARY_TYPE_MAP = {
    "malware":           "malware_download",
    "botnet":            "botnet_cc",
    "c2":                "botnet_cc",
    "phishing":          "phishing",
    "ransomware":        "ransomware",
    "exploit":           "exploit",
    "rat":               "rat",
    "trojan":            "trojan",
    "infostealer":       "infostealer",
    "ddos":              "ddos",
    "spam":              "spam",
    "scanner":           "scanner",
    "miner":             "coinminer",
    "coinminer":         "coinminer",
    "apt":               "malware_download",
}


# ── HTTP Helper ───────────────────────────────────────────────────────────────
def _api_get(url: str, api_key: str, params: dict = None) -> dict:
    """Make a GET request to the OTX API and return parsed JSON."""
    if params:
        query = "&".join(f"{k}={v}" for k, v in params.items())
        url = f"{url}?{query}"

    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={
        "X-OTX-API-KEY": api_key,
        "Accept":        "application/json",
        "User-Agent":    "UTIX/2.0 (Threat Intelligence Connector)",
    })
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_dt(s: str) -> Optional[datetime]:
    """Parse an OTX datetime string to UTC datetime."""
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# ── Confidence Calculation ────────────────────────────────────────────────────
def _calc_confidence(
    adversary_score: Optional[float],
    tlp: str,
    ioc_type: str,
) -> int:
    """
    Compute confidence for an AlienVault OTX IOC.

    AlienVault is a reputation_engine type source (reliability=0.75).
    Base confidence:  binary_vendor_confidence("alienvault")
    Adversary score:  if pulse has score 0-10, normalise to extra bonus
    TLP modifier:     RED=+10, AMBER=+5

    Final = clamp(base + score_bonus + tlp_bonus, 0, 100)
    """
    # Base using binary_vendor_confidence (reputation_engine, rel=0.75)
    base = binary_vendor_confidence("alienvault", reliability=0.75)

    # Adversary score bonus: 0–10 → 0–15 bonus points
    score_bonus = 0
    if adversary_score is not None and adversary_score > 0:
        score_bonus = int(round((adversary_score / 10.0) * 15))

    # TLP bonus
    tlp_bonus = TLP_CONFIDENCE.get(str(tlp).upper(), 0)

    return max(0, min(100, base + score_bonus + tlp_bonus))


def _infer_threat_type(pulse: dict) -> Optional[str]:
    """Infer UTIX threat type from OTX pulse tags and name."""
    combined = " ".join([
        pulse.get("name", ""),
        " ".join(pulse.get("tags", [])),
        pulse.get("adversary", ""),
    ]).lower()

    for keyword, threat_type in OTX_ADVERSARY_TYPE_MAP.items():
        if keyword in combined:
            return threat_type
    return "unknown"


# ── STIX Helpers ──────────────────────────────────────────────────────────────
def _make_stix_indicator(ioc: dict, ioc_db_id: str, threat_type: str) -> Optional[stix2.Indicator]:
    """Build a STIX 2.1 Indicator from an OTX IOC."""
    try:
        ioc_type  = ioc.get("_utix_ioc_type")
        ioc_value = ioc.get("indicator", "")

        pattern_map = {
            "ip:port":     f"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '{ioc_value}']",
            "domain":      f"[domain-name:value = '{ioc_value}']",
            "url":         f"[url:value = '{ioc_value}']",
            "sha256_hash": f"[file:hashes.'SHA-256' = '{ioc_value}']",
            "md5_hash":    f"[file:hashes.'MD5' = '{ioc_value}']",
            "sha1_hash":   f"[file:hashes.'SHA-1' = '{ioc_value}']",
        }
        pattern = pattern_map.get(ioc_type)
        if not pattern:
            return None

        return stix2.Indicator(
            name            = f"AlienVault OTX — {ioc_type}: {ioc_value[:60]}",
            pattern         = pattern,
            pattern_type    = "stix",
            indicator_types = [threat_type.replace("_", "-")],
            valid_from      = datetime.now(timezone.utc),
            description     = f"AlienVault OTX IOC. Pulse: {ioc.get('_pulse_name', '')}",
            labels          = ["alienvault-otx"],
        )
    except Exception:
        return None


def _save_stix(conn, source_id: str, ioc_id: str, stix_obj) -> None:
    """Persist a STIX object to the database."""
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO stix_objects (source_id, ioc_id, stix_id, stix_type, stix_json)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (stix_id) DO NOTHING
        """, (source_id, ioc_id, stix_obj.id, stix_obj.type, stix_obj.serialize()))
        cur.close()
    except Exception:
        conn.rollback()


# ── Pulse Processing ──────────────────────────────────────────────────────────
def _process_pulse(
    conn,
    source_id: str,
    pulse: dict,
    upsert_ioc,
    upsert_malware,
    link_ioc_malware,
    api_key: str,
) -> int:
    """Process a single OTX pulse and upsert all its IOCs."""
    processed = 0
    pulse_id   = pulse.get("id", "")
    pulse_name = pulse.get("name", "Unknown Pulse")
    pulse_tlp  = pulse.get("tlp", "WHITE")
    try:
        adv_score = float(pulse.get("adversary_score") or 0)
    except (TypeError, ValueError):
        adv_score = 0.0
    first_seen = _parse_dt(pulse.get("created", ""))
    last_seen  = _parse_dt(pulse.get("modified", ""))
    threat_type = _infer_threat_type(pulse)

    # Tags as UTIX tags array
    raw_tags = pulse.get("tags") or []
    if isinstance(raw_tags, str): raw_tags = [raw_tags]
    tags = [str(t).lower() for t in raw_tags if t][:10]
    tags.append("alienvault-otx")

    # Malware family from pulse — OTX returns either:
    #   list of dicts:   [{"display_name": "Emotet", ...}]
    #   list of strings: ["Emotet"]
    #   plain string:    "Emotet"
    malware_family = pulse.get("malware_families")
    if isinstance(malware_family, list) and malware_family:
        first = malware_family[0]
        if isinstance(first, dict):
            malware_family = first.get("display_name", "") or first.get("name", "") or ""
        elif isinstance(first, str):
            malware_family = first
        else:
            malware_family = ""
    elif isinstance(malware_family, str):
        malware_family = malware_family.strip()
    else:
        malware_family = ""

    indicators = pulse.get("indicators", [])

    for ind in indicators:
        raw_type   = ind.get("type", "")
        ioc_type   = OTX_TYPE_MAP.get(raw_type)
        if not ioc_type:
            continue    # skip unsupported types

        raw_value = str(ind.get("indicator", "")).strip()
        if not raw_value or len(raw_value) < 3:
            continue

        # For ip:port, OTX gives plain IPs — format as ip:port if port known
        if ioc_type == "ip:port" and ":" not in raw_value:
            raw_value = f"{raw_value}:0"   # placeholder port

        confidence = _calc_confidence(adv_score, pulse_tlp, ioc_type)

        # IOC first_seen from indicator or pulse
        ind_first = _parse_dt(ind.get("created", "")) or first_seen

        # upsert the IOC
        try:
            ioc_id = upsert_ioc(
                conn, source_id,
                ioc_value    = raw_value,
                ioc_type     = ioc_type,
                threat_type  = threat_type,
                confidence   = confidence,
                is_active    = True,
                reporter     = pulse.get("author_name", "AlienVault OTX"),
                tags         = tags,
                country      = ind.get("country_code") or None,
                first_seen   = ind_first,
                last_seen    = last_seen,
                _source_name = "AlienVault",
            )

            # Link malware family if present
            if malware_family and ioc_id:
                try:
                    mf_id = upsert_malware(conn, malware_family)
                    link_ioc_malware(conn, ioc_id, mf_id, confidence=confidence)
                except Exception:
                    pass

            # Save STIX
            ind["_utix_ioc_type"] = ioc_type
            ind["_pulse_name"]    = pulse_name
            stix_obj = _make_stix_indicator(ind, ioc_id, threat_type)
            if stix_obj:
                _save_stix(conn, source_id, ioc_id, stix_obj)

            processed += 1

        except Exception as e:
            print(f"  [!] AlienVault IOC error ({raw_value}): {e}")
            conn.rollback()
            continue

    conn.commit()
    return processed


# ── Main Connector Entry Point ────────────────────────────────────────────────
def run_alienvault(
    conn,
    get_source_id,
    upsert_ioc,
    upsert_malware,
    link_ioc_malware,
    update_source_run,
    api_key: str,
    max_pages: int = 5,
) -> int:
    """
    Fetch and ingest IOCs from AlienVault OTX subscribed pulses.

    Parameters
    ----------
    conn               : psycopg2 connection
    get_source_id      : callable(conn, name) → str UUID
    upsert_ioc         : callable from main.py
    upsert_malware     : callable from main.py
    link_ioc_malware   : callable from main.py
    update_source_run  : callable from main.py
    api_key            : AlienVault OTX API key (free at otx.alienvault.com)
    max_pages          : max pages of subscribed pulses to fetch (20 pulses/page)

    Returns
    -------
    Total IOCs processed (int)
    """
    print("\n[AlienVault OTX] Starting ingestion...")
    source_id = get_source_id(conn, "AlienVault")
    total     = 0
    page      = 1

    # ── Ensure source row exists ──────────────────────────────────────────────
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO sources (name, type, base_url)
            VALUES ('AlienVault', 'alienvault', 'https://otx.alienvault.com/api/v1')
            ON CONFLICT (name) DO NOTHING
        """)
        conn.commit()
        cur.close()
        source_id = get_source_id(conn, "AlienVault")
    except Exception as e:
        print(f"  [!] Source row error: {e}")
        conn.rollback()

    # ── Fetch subscribed pulses page by page ──────────────────────────────────
    while page <= max_pages:
        print(f"  [AlienVault] Fetching page {page}/{max_pages}...")
        try:
            data = _api_get(OTX_SUBSCRIBED, api_key, params={
                "limit": 20,
                "page":  page,
            })
        except Exception as e:
            print(f"  [!] AlienVault API error (page {page}): {e}")
            break

        pulses = data.get("results", [])
        if not pulses:
            print(f"  [AlienVault] No more pulses at page {page}.")
            break

        for pulse in pulses:
            pulse_name = pulse.get("name", "?")
            n_iocs     = len(pulse.get("indicators", []))
            print(f"    → Pulse: '{pulse_name[:60]}' ({n_iocs} indicators)")

            count = _process_pulse(
                conn, source_id, pulse,
                upsert_ioc, upsert_malware, link_ioc_malware, api_key,
            )
            total += count
            print(f"      ✓ Ingested {count} IOCs")
            time.sleep(REQUEST_DELAY)

        # Check if there's a next page
        if not data.get("next"):
            break

        page += 1
        time.sleep(REQUEST_DELAY)

    update_source_run(conn, source_id)
    print(f"\n[AlienVault OTX] Done. Total IOCs ingested: {total}")
    return total
