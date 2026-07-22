"""
exports.py  —  From Intelligence to Action (Pillar 2)
======================================================
Turns the *currently-live* IOC set into artifacts defenders consume:

  edl        — plain-text External Dynamic List (Palo Alto EDL,
               pfSense/OPNsense URL alias, Fortinet threat feed…)
  suricata   — Suricata IDS rules
  snort      — Snort 2.x rules
  sigma      — Sigma detection rules (DNS + hash variants)
  stix       — STIX 2.1 Bundle (JSON)

The killer property: every export is filtered by DECAYED confidence
(corroborated where available) and revocation status.  Because scores
decay continuously, stale IOCs drop out of the feed automatically —
a blocklist that cleans itself.
"""

import json
import uuid
from datetime import datetime, timezone

from psycopg2.extras import RealDictCursor

from scoring import DECAY_RULES, DEFAULT_DECAY_RULE

# stix2 is in requirements.txt; degrade gracefully if missing.
try:
    import stix2  # noqa: F401
    _HAS_STIX2 = True
except Exception:
    _HAS_STIX2 = False


# ── Shared query: the live, high-confidence IOC set ──────────────────────────
def fetch_live_iocs(conn, min_confidence: int, ioc_types=None, limit: int = 50000):
    """
    Return active, non-revoked IOCs whose live confidence
    (corroborated→decayed if present, else decayed, else raw)
    meets the threshold.  Deduplicated across sources.
    """
    cur = conn.cursor(cursor_factory=RealDictCursor)
    params = []
    type_filter = ""
    if ioc_types:
        type_filter = "AND i.ioc_type = ANY(%s)"
        params.append(list(ioc_types))
    params.extend([min_confidence, limit])

    cur.execute(f"""
        SELECT i.ioc_value, i.ioc_type,
               MAX(COALESCE(i.decayed_confidence, i.confidence, 0)) AS live_confidence,
               MAX(COALESCE(i.corroborated_confidence, i.confidence, 0)) AS corroborated,
               COUNT(DISTINCT i.source_id)          AS source_count,
               ARRAY_AGG(DISTINCT s.name)           AS sources,
               MIN(i.first_seen)                    AS first_seen,
               MAX(i.last_seen)                     AS last_seen,
               MAX(i.threat_type)                   AS threat_type
        FROM iocs i
        JOIN sources s ON s.id = i.source_id
        WHERE i.is_active = TRUE
          {type_filter}
        GROUP BY i.ioc_value, i.ioc_type
        HAVING MAX(COALESCE(i.decayed_confidence, i.confidence, 0)) >= %s
        ORDER BY live_confidence DESC
        LIMIT %s
    """, params)
    rows = cur.fetchall()
    cur.close()

    # post-filter revoked (score below type's revoke threshold)
    live = []
    for r in rows:
        rule = DECAY_RULES.get(r["ioc_type"], DEFAULT_DECAY_RULE)
        if r["live_confidence"] >= rule["revoke_at"]:
            live.append(r)
    return live


def _ip_only(value: str) -> str:
    """'1.2.3.4:447' → '1.2.3.4'"""
    return value.rsplit(":", 1)[0] if ":" in value and value.count(":") == 1 else value


def _header(kind: str, count: int, min_conf: int) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (f"# UTIX {kind} export — generated {now}\n"
            f"# {count} entries | min live (decayed) confidence: {min_conf}\n"
            f"# Self-cleaning: entries drop out automatically as confidence decays.\n")


# ── 1. EDL / plain blocklists ─────────────────────────────────────────────────
def export_edl(conn, min_confidence: int, kind: str = "ip", limit: int = 50000) -> str:
    """
    kind: 'ip' | 'domain' | 'url'
    Returns newline-separated plain text usable as a Palo Alto EDL,
    pfSense alias URL, or generic firewall feed.
    """
    type_map = {
        "ip":     ["ip:port"],
        "domain": ["domain"],
        "url":    ["url"],
    }
    ioc_types = type_map.get(kind, ["ip:port"])
    rows = fetch_live_iocs(conn, min_confidence, ioc_types, limit)

    seen, lines = set(), []
    for r in rows:
        val = _ip_only(r["ioc_value"]) if kind == "ip" else r["ioc_value"]
        if val not in seen:
            seen.add(val)
            lines.append(val)
    return _header(f"EDL ({kind})", len(lines), min_confidence) + "\n".join(lines) + "\n"


# ── 2. Suricata rules ─────────────────────────────────────────────────────────
_SID_BASE = 9100000  # private SID range

def export_suricata(conn, min_confidence: int, limit: int = 20000) -> str:
    rows = fetch_live_iocs(conn, min_confidence,
                           ["ip:port", "domain", "url"], limit)
    out = [_header("Suricata rules", len(rows), min_confidence)]
    sid = _SID_BASE
    for r in rows:
        conf   = r["live_confidence"]
        msg    = (r["threat_type"] or "malicious").replace('"', "'")
        srcs   = ",".join(r["sources"][:3])
        if r["ioc_type"] == "ip:port":
            ip = _ip_only(r["ioc_value"])
            port = r["ioc_value"].rsplit(":", 1)[1] if ":" in r["ioc_value"] else "any"
            out.append(
                f'alert ip $HOME_NET any -> {ip} {port} '
                f'(msg:"UTIX {msg} C2/IOC conf={conf} src={srcs}"; '
                f'classtype:trojan-activity; sid:{sid}; rev:1;)')
        elif r["ioc_type"] == "domain":
            dom = r["ioc_value"].replace('"', "")
            out.append(
                f'alert dns $HOME_NET any -> any any '
                f'(msg:"UTIX malicious domain {dom} conf={conf}"; '
                f'dns.query; content:"{dom}"; nocase; '
                f'classtype:trojan-activity; sid:{sid}; rev:1;)')
        elif r["ioc_type"] == "url":
            # match on the path portion over HTTP
            try:
                path = "/" + r["ioc_value"].split("/", 3)[3]
            except IndexError:
                path = "/"
            path = path.replace('"', "").replace(";", "")[:120]
            if len(path) > 1:
                out.append(
                    f'alert http $HOME_NET any -> $EXTERNAL_NET any '
                    f'(msg:"UTIX malicious URL conf={conf}"; '
                    f'http.uri; content:"{path}"; '
                    f'classtype:trojan-activity; sid:{sid}; rev:1;)')
        sid += 1
    return "\n".join(out) + "\n"


# ── 3. Snort 2.x rules ────────────────────────────────────────────────────────
def export_snort(conn, min_confidence: int, limit: int = 20000) -> str:
    rows = fetch_live_iocs(conn, min_confidence, ["ip:port"], limit)
    out = [_header("Snort rules", len(rows), min_confidence)]
    sid = _SID_BASE + 500000
    for r in rows:
        ip   = _ip_only(r["ioc_value"])
        port = r["ioc_value"].rsplit(":", 1)[1] if ":" in r["ioc_value"] else "any"
        msg  = (r["threat_type"] or "botnet C2").replace('"', "'")
        out.append(
            f'alert ip $HOME_NET any -> {ip} {port} '
            f'(msg:"UTIX {msg} conf={r["live_confidence"]}"; '
            f'classtype:trojan-activity; sid:{sid}; rev:1;)')
        sid += 1
    return "\n".join(out) + "\n"


# ── 4. Sigma rules ────────────────────────────────────────────────────────────
def export_sigma(conn, min_confidence: int, limit: int = 5000) -> str:
    """
    Emits two Sigma rules (YAML documents): one for DNS queries to
    malicious domains, one for file hashes.  List-based, so SIEMs can
    ingest them as lookup detections.
    """
    now = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    domains = fetch_live_iocs(conn, min_confidence, ["domain"], limit)
    hashes  = fetch_live_iocs(conn, min_confidence,
                              ["sha256_hash", "md5_hash", "sha1_hash"], limit)

    def yaml_list(items, indent=12):
        pad = " " * indent
        return "\n".join(f"{pad}- '{i}'" for i in items) or f"{pad}- 'none'"

    dom_vals  = [d["ioc_value"] for d in domains][:2000]
    hash_vals = [h["ioc_value"] for h in hashes][:2000]

    doc1 = f"""title: UTIX - DNS Query to Known Malicious Domain
id: {uuid.uuid4()}
status: experimental
description: Detects DNS queries to domains in the UTIX live high-confidence set (decayed confidence >= {min_confidence}). List self-cleans as scores decay.
author: UTIX
date: {now}
references:
    - https://threatfox.abuse.ch/
    - https://urlhaus.abuse.ch/
logsource:
    category: dns_query
detection:
    selection:
        QueryName:
{yaml_list(dom_vals)}
    condition: selection
falsepositives:
    - Sinkholed or remediated domains not yet decayed
level: high
tags:
    - attack.command_and_control
    - attack.t1071.004
"""

    doc2 = f"""title: UTIX - Execution of Known Malware Hash
id: {uuid.uuid4()}
status: experimental
description: Detects process creation with an image hash present in the UTIX live high-confidence set (decayed confidence >= {min_confidence}).
author: UTIX
date: {now}
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Hashes|contains:
{yaml_list(hash_vals)}
    condition: selection
falsepositives:
    - Unknown
level: critical
tags:
    - attack.execution
    - attack.t1204
"""
    return doc1 + "---\n" + doc2


# ── 5. STIX 2.1 bundle ────────────────────────────────────────────────────────
_STIX_PATTERN = {
    "ip:port":     lambda v: f"[ipv4-addr:value = '{_ip_only(v)}']",
    "domain":      lambda v: f"[domain-name:value = '{v}']",
    "url":         lambda v: "[url:value = '" + v.replace("\\", "\\\\").replace("'", "\\'") + "']",
    "md5_hash":    lambda v: f"[file:hashes.MD5 = '{v}']",
    "sha1_hash":   lambda v: f"[file:hashes.'SHA-1' = '{v}']",
    "sha256_hash": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
}

def export_stix(conn, min_confidence: int, limit: int = 10000) -> str:
    rows = fetch_live_iocs(conn, min_confidence, list(_STIX_PATTERN), limit)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    objects = []
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'utix-platform')}"
    objects.append({
        "type": "identity", "spec_version": "2.1", "id": identity_id,
        "created": now_iso, "modified": now_iso,
        "name": "UTIX", "identity_class": "system",
        "description": "Unified Threat Intelligence eXchange — self-cleaning feed",
    })

    for r in rows:
        patt_fn = _STIX_PATTERN.get(r["ioc_type"])
        if not patt_fn:
            continue
        first = (r["first_seen"] or datetime.now(timezone.utc))
        first_iso = first.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects.append({
            "type": "indicator", "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, r['ioc_value'] + r['ioc_type'])}",
            "created": first_iso, "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"{r['threat_type'] or 'malicious'} {r['ioc_type']}",
            "pattern": patt_fn(r["ioc_value"]),
            "pattern_type": "stix",
            "valid_from": first_iso,
            "confidence": int(r["live_confidence"]),
            "labels": ["malicious-activity"],
            "external_references": [
                {"source_name": s, "description": "vouching source"}
                for s in (r["sources"] or [])[:5]
            ],
        })

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    if _HAS_STIX2:
        # round-trip through the library for validation when available
        try:
            parsed = stix2.parse(json.dumps(bundle), allow_custom=True)
            return parsed.serialize(pretty=True)
        except Exception:
            pass
    return json.dumps(bundle, indent=2, default=str)


EXPORTERS = {
    "edl-ip":     lambda conn, mc, lim: ("text/plain", export_edl(conn, mc, "ip", lim)),
    "edl-domain": lambda conn, mc, lim: ("text/plain", export_edl(conn, mc, "domain", lim)),
    "edl-url":    lambda conn, mc, lim: ("text/plain", export_edl(conn, mc, "url", lim)),
    "suricata":   lambda conn, mc, lim: ("text/plain", export_suricata(conn, mc, lim)),
    "snort":      lambda conn, mc, lim: ("text/plain", export_snort(conn, mc, lim)),
    "sigma":      lambda conn, mc, lim: ("text/yaml",  export_sigma(conn, mc, lim)),
    "stix":       lambda conn, mc, lim: ("application/json", export_stix(conn, mc, lim)),
}
