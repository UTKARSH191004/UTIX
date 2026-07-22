"""
logmatch.py  —  Local Relevance Matching (Pillar 3)
====================================================
Cross-matches the user's OWN telemetry (DNS logs, firewall exports,
proxy logs, EDR hash dumps — any text) against the UTIX IOC database.

This flips the dashboard's headline from "500,000 IOCs ingested" to
"3 of your hosts talked to a Feodo C2 this week."

Pipeline:
  1. Extract candidate observables from raw text with regexes
     (IPv4, domains, URLs, MD5/SHA1/SHA256).  Defanged notation
     (hxxp://, 1.2.3[.]4, example[.]com) is automatically refanged.
  2. Batch-match candidates against `iocs` (value + type aware:
     an IP also matches `ip:port` IOCs like 1.2.3.4:447).
  3. Persist a `match_jobs` row and one `local_matches` row per hit
     so the SOC has an audit trail.
"""

import re
from datetime import datetime, timezone

from psycopg2.extras import RealDictCursor

# ── Extraction regexes ────────────────────────────────────────────────────────
_RE_IPV4   = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_RE_SHA1   = re.compile(r"\b[a-fA-F0-9]{40}\b")
_RE_MD5    = re.compile(r"\b[a-fA-F0-9]{32}\b")
_RE_URL    = re.compile(r"\bhttps?://[^\s\"'<>]{4,500}", re.IGNORECASE)
# domain: at least one dot, plausible TLD, not preceded/followed by more label chars
_RE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE)

_PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "0.", "169.254.",
                     "255.", "224.")
_COMMON_FP_DOMAINS = {
    "schemas.microsoft.com", "www.w3.org", "example.com", "localhost.localdomain",
}


def refang(text: str) -> str:
    """Normalize common defanging: hxxp → http, [.] → ., (dot) → . …"""
    t = text
    t = re.sub(r"hxxps?://", lambda m: m.group(0).replace("xx", "tt"), t, flags=re.I)
    t = t.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("(dot)", ".")
    t = t.replace("[:]", ":").replace("[://]", "://").replace("[at]", "@")
    return t


def _is_private_ip(ip: str) -> bool:
    if ip.startswith(_PRIVATE_PREFIXES):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return 16 <= second <= 31
        except (ValueError, IndexError):
            return False
    return False


def extract_observables(text: str, max_lines: int = 200000):
    """
    Yield dicts: {observable, observable_type, line_number, line_sample}
    observable_type ∈ ip | domain | url | md5_hash | sha1_hash | sha256_hash
    """
    seen = set()
    for lineno, raw_line in enumerate(text.splitlines()[:max_lines], start=1):
        line = refang(raw_line)
        sample = raw_line.strip()[:300]

        def emit(value, otype):
            key = (value.lower(), otype)
            if key in seen:
                return None
            seen.add(key)
            return {"observable": value, "observable_type": otype,
                    "line_number": lineno, "line_sample": sample}

        consumed_hashes = set()
        for m in _RE_SHA256.finditer(line):
            consumed_hashes.add(m.group(0).lower())
            o = emit(m.group(0).lower(), "sha256_hash")
            if o: yield o
        for m in _RE_SHA1.finditer(line):
            v = m.group(0).lower()
            if any(v in h for h in consumed_hashes):
                continue
            consumed_hashes.add(v)
            o = emit(v, "sha1_hash")
            if o: yield o
        for m in _RE_MD5.finditer(line):
            v = m.group(0).lower()
            if any(v in h for h in consumed_hashes):
                continue
            o = emit(v, "md5_hash")
            if o: yield o

        urls = []
        for m in _RE_URL.finditer(line):
            u = m.group(0).rstrip(".,;)]}\"'")
            urls.append(u)
            o = emit(u, "url")
            if o: yield o

        for m in _RE_IPV4.finditer(line):
            ip = m.group(0)
            if _is_private_ip(ip):
                continue
            o = emit(ip, "ip")
            if o: yield o

        for m in _RE_DOMAIN.finditer(line):
            d = m.group(0).lower()
            if d in _COMMON_FP_DOMAINS:
                continue
            if _RE_IPV4.fullmatch(d):          # "1.2.3.4" also matches domain re
                continue
            if any(d in u.lower() for u in urls):   # already covered by a URL
                # still emit the bare domain — DNS-log matching needs it
                pass
            o = emit(d, "domain")
            if o: yield o


# ── DB matching ───────────────────────────────────────────────────────────────
def match_observables(conn, observables: list[dict]) -> list[dict]:
    """
    Match extracted observables against the iocs table.
    IPs match both exact 'ip:port' values and the IP prefix of ip:port IOCs.
    Returns hit dicts joined with IOC metadata.
    """
    if not observables:
        return []

    ips     = [o for o in observables if o["observable_type"] == "ip"]
    domains = [o for o in observables if o["observable_type"] == "domain"]
    urls    = [o for o in observables if o["observable_type"] == "url"]
    hashes  = [o for o in observables if o["observable_type"].endswith("_hash")]

    cur = conn.cursor(cursor_factory=RealDictCursor)
    hits = []

    def run(sql, params, group):
        if not group:
            return
        lookup = {}
        for o in group:
            lookup.setdefault(o["observable"].lower(), o)
        cur.execute(sql, params)
        for row in cur.fetchall():
            key = row.pop("_match_key").lower()
            obs = lookup.get(key)
            if obs:
                hits.append({**obs, **dict(row)})

    base_select = """
        SELECT {match_key} AS _match_key,
               i.id::text AS ioc_id, i.ioc_value, i.ioc_type, i.threat_type,
               COALESCE(i.decayed_confidence, i.confidence) AS live_confidence,
               i.corroborated_confidence, i.source_count, i.is_active,
               i.first_seen::text, i.last_seen::text, s.name AS source
        FROM iocs i JOIN sources s ON s.id = i.source_id
        WHERE {where}
    """

    # IPs: exact ip:port value OR ip prefix of ip:port
    run(base_select.format(
            match_key="split_part(i.ioc_value, ':', 1)",
            where="i.ioc_type = 'ip:port' AND split_part(i.ioc_value, ':', 1) = ANY(%s)"),
        ([o["observable"] for o in ips],), ips)

    run(base_select.format(
            match_key="lower(i.ioc_value)",
            where="i.ioc_type = 'domain' AND lower(i.ioc_value) = ANY(%s)"),
        ([o["observable"].lower() for o in domains],), domains)

    run(base_select.format(
            match_key="lower(i.ioc_value)",
            where="i.ioc_type = 'url' AND lower(i.ioc_value) = ANY(%s)"),
        ([o["observable"].lower() for o in urls],), urls)

    run(base_select.format(
            match_key="lower(i.ioc_value)",
            where="i.ioc_type IN ('md5_hash','sha1_hash','sha256_hash') "
                  "AND lower(i.ioc_value) = ANY(%s)"),
        ([o["observable"].lower() for o in hashes],), hashes)

    cur.close()
    return hits


def run_match_job(conn, text: str, label: str = "pasted text") -> dict:
    """
    Full pipeline: extract → match → persist.  Returns summary + hits.
    """
    observables = list(extract_observables(text))
    hits = match_observables(conn, observables)

    cur = conn.cursor()
    cur.execute("""
        INSERT INTO match_jobs (label, total_lines, observables, hits)
        VALUES (%s, %s, %s, %s) RETURNING id
    """, (label[:200], text.count("\n") + 1, len(observables), len(hits)))
    row = cur.fetchone()
    job_id = row["id"] if isinstance(row, dict) else row[0]

    for h in hits:
        cur.execute("""
            INSERT INTO local_matches
                (job_id, ioc_id, observable, observable_type,
                 line_number, line_sample)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (job_id, h["ioc_id"], h["observable"], h["observable_type"],
              h["line_number"], h["line_sample"]))
    conn.commit()
    cur.close()

    return {
        "job_id":       str(job_id),
        "label":        label,
        "total_lines":  text.count("\n") + 1,
        "observables":  len(observables),
        "hits":         hits,
        "hit_count":    len(hits),
        "matched_at":   datetime.now(timezone.utc).isoformat(),
    }
