"""
scoring.py  ——  IOC Risk & Confidence Scoring Formulas
=======================================================
FULLY ALIGNED to TIP_Intelligence_Processing_Architecture.pdf

Sections implemented
---------------------
Section 2.2  Case 1  — Vendor gives a direct/normalized score
Section 2.3  Case 2  — Binary vendor (yes/no only)
Section 2.4  Case 3  — Multiple vendors, weighted avg + corroboration
Section 2.5         — Mixed binary and scored vendors
Section 2.6         — Edge case: untrustworthy high-scoring vendor
Section 3.2         — MISP polynomial decay formula
Section 3.4         — Three decay rules (IP/URL, Domain, File Hash)
Section 3.6         — Reaction points and revocation thresholds
"""

import math
from datetime import datetime, timezone
from typing import Optional


# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 2 — THE SCORING ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# ── Source Reliability (Section 2.3) ─────────────────────────────────────────
# From document: 0.95 = extremely reliable, 0.75 = moderate,
#                0.35 = low, 0.00 = completely unknown → floor of 50
SOURCE_RELIABILITY: dict[str, float] = {
    "VirusTotal":    0.93,
    "ThreatFox":     0.85,   # document table: malware_analysis, rel=0.85
    "abuse.ch":      0.95,
    "MalwareBazaar": 0.90,   # document table: malware_analysis, rel=0.90
    "Feodo Tracker": 0.85,
    "URLhaus":       0.85,
    "Spamhaus":      0.95,
    "CrowdStrike":   0.95,
    "AlienVault":    0.75,   # OTX — community reputation engine
    "AbuseIPDB":     0.80,
    "Blocklist.de":  0.75,
    "PhishTank":     0.70,
    "OpenPhish":     0.85,
    "TwitterBot":    0.25,
}

def get_reliability(source_name: str) -> float:
    """Return vendor reliability [0.0, 1.0]. Unknown returns 0.00 (→ floor 50)."""
    key = source_name.lower()
    for name, rel in SOURCE_RELIABILITY.items():
        if name.lower() == key:
            return rel
    return 0.00


# ── Case 2: Binary Vendor Tables (Section 2.3) ───────────────────────────────
# Exact values from document table:
#
#  Signal Type         Base  Boost  Examples
#  malware_analysis     65    20    URLhaus, Feodo Tracker
#  human_curated        55    25    Spamhaus, CrowdStrike
#  reputation_engine    55    20    AbuseIPDB, AlienVault OTX
#  honeypot_sensor      50    20    Blocklist.de, CI Army List
#  community_verified   45    20    PhishTank, OpenPhish
#  automated_scraping   35    15    Twitter OSINT bots
#  unknown              30    10    Brand new / unclassified

BINARY_BASE: dict[str, int] = {
    "malware_analysis":   65,
    "human_curated":      55,
    "reputation_engine":  55,
    "honeypot_sensor":    50,
    "community_verified": 45,
    "automated_scraping": 35,
    "unknown":            30,
}

BINARY_BOOST: dict[str, int] = {
    "malware_analysis":   20,
    "human_curated":      25,
    "reputation_engine":  20,
    "honeypot_sensor":    20,
    "community_verified": 20,
    "automated_scraping": 15,
    "unknown":            10,
}

# Map source names → signal type
BINARY_SOURCE_TYPE: dict[str, str] = {
    "threatfox":      "malware_analysis",
    "abuse.ch":       "human_curated",
    "urlhaus":        "malware_analysis",
    "sslbl":          "malware_analysis",
    "feodo tracker":  "malware_analysis",
    "feodo":          "malware_analysis",
    "malwarebazaar":  "malware_analysis",
    "spamhaus":       "human_curated",
    "crowdstrike":    "human_curated",
    "abuseipdb":      "reputation_engine",
    "alienvault":     "reputation_engine",
    "blocklist.de":   "honeypot_sensor",
    "ci army list":   "honeypot_sensor",
    "phishtank":      "community_verified",
    "openphish":      "community_verified",
    "twitterbot":     "automated_scraping",
}

def binary_vendor_confidence(
    source_name: str,
    reliability: Optional[float] = None,
) -> int:
    """
    Section 2.3 — Case 2: Binary (yes/no) vendor confidence score.

    Document formula:
        confidence = BASE[signal_type] + (reliability × BOOST[signal_type])

    Special case: reliability = 0.00 (completely unknown) → neutral floor of 50

    Verified examples from document table:
        Spamhaus DROP  (human_curated,    rel=0.95): 55+(0.95×25) = 78.75 → 79  ✓
        TOR Exit Nodes (human_curated,    rel=0.90): 55+(0.90×25) = 77.50 → 78  ✓
        URLhaus        (malware_analysis, rel=0.85): 65+(0.85×20) = 82.00 → 82  ✓
        MalwareBazaar  (malware_analysis, rel=0.90): 65+(0.90×20) = 83.00 → 83  ✓
        Feodo Tracker  (malware_analysis, rel=0.85): 65+(0.85×20) = 82.00 → 82  ✓
        ThreatFox      (malware_analysis, rel=0.85): 65+(0.85×20) = 82.00 → 82  ✓
        Blocklist.de   (honeypot_sensor,  rel=0.75): 50+(0.75×20) = 65.00 → 65  ✓
        PhishTank      (community_verif., rel=0.70): 45+(0.70×20) = 59.00 → 59  ✓
        TwitterBot     (auto_scraping,    rel=0.25): 35+(0.25×15) = 38.75 → 39  ✓
        Unknown        (unknown,          rel=0.00): neutral floor → 50           ✓
    """
    if reliability is None:
        reliability = get_reliability(source_name)

    # Unknown source: return neutral floor
    if reliability == 0.00:
        return 50

    sig_type = BINARY_SOURCE_TYPE.get(source_name.lower(), "unknown")
    base  = BINARY_BASE.get(sig_type, 30)
    boost = BINARY_BOOST.get(sig_type, 10)
    score = base + (reliability * boost)
    return int(max(0, min(100, round(score))))


# ── Case 1: Direct Score Normalization (Section 2.2) ────────────────────────
# Document examples:
#   MalwareBazaar: number 0–100       → use directly
#   VirusTotal:    X of Y engines     → (X/Y) * 100
#   AbuseIPDB:     percentage         → use directly (78% → 78)
#   PhishTank:     "verified"         → 90
#   AlienVault:    "malicious"        → 90  (no source is infallible, leave room)
#   URLhaus:       "yes"              → 85

DIRECT_SCORE_MAP: dict[str, int] = {
    "malicious": 90,
    "verified":  90,
    "yes":       85,
    "no":         0,
    "clean":      0,
    "harmless":   0,
}

def normalize_direct_score(raw_value, total: Optional[int] = None) -> int:
    """
    Section 2.2 — Case 1: Normalize a vendor's direct score to [0, 100].

    If raw_value is a string label → map via DIRECT_SCORE_MAP
    If raw_value is a ratio (X of Y) → pass raw_value=X, total=Y
    If raw_value is a percentage → pass raw_value=78 (used directly)
    """
    if isinstance(raw_value, str):
        return DIRECT_SCORE_MAP.get(raw_value.lower().strip(), 50)
    if total is not None and total > 0:
        return int(max(0, min(100, round((raw_value / total) * 100))))
    return int(max(0, min(100, round(raw_value))))


# ── Case 2: VirusTotal sigmoid (Section 2.2 + Section 4) ────────────────────
def vt_detection_rate(
    malicious_count: int,
    total_engines: int,
    suspicious_count: int = 0,
) -> int:
    """
    VirusTotal: X of Y engines detected → confidence score.

    Section 2.2 — Case 1: (X ÷ Y) × 100

    Document says: "VirusTotal converts detection ratios directly because
    weak detection (7 out of 94) should produce a low score."
    Example: 12/94 engines → (12÷94)×100 = 13
    """
    if total_engines <= 0:
        return 0
    return int(max(0, min(100, round((malicious_count / total_engines) * 100))))


# ── Case 3 Step 1: Recency Factor (Section 2.4) ──────────────────────────────
def recency_factor(days_ago: float) -> float:
    """
    Section 2.4 Step 1 — Recency factor for vendor report freshness.

    Document formula:
        recency_factor = max(0.1,  1 - daysAgo / 365)

    Examples:
        today     → 1.000  (full weight)
        30 days   → 0.918
        180 days  → 0.507
        365+ days → 0.100  (minimum floor)
    """
    return max(0.1, 1.0 - days_ago / 365.0)


def vendor_weight(reliability: float, days_ago: float = 0.0) -> float:
    """
    Section 2.4 Step 1 — Combined vendor weight.

    Document formula:
        weight = reliability × recency_factor(daysAgo)
    """
    return reliability * recency_factor(days_ago)


# ── Case 3 Step 3: Corroboration Matrix (Section 2.4) ────────────────────────
def calculate_multi_vendor_corroboration(vendor_scores: list[int]) -> int:
    """
    Section 2.4 Step 3 — Pairwise agreement/disagreement matrix.

    From document quick-reference table:
        diff  0–5    Strong agreement    → +3
        diff  6–15   General agreement   → +2
        diff  16–25  Neutral             →  0
        diff  26–40  Mild disagreement   → -2
        diff  41+    Strong disagreement → -5

    Final is clamped: max(0, min(100, result)) at the aggregate level.
    """
    corroboration = 0
    n = len(vendor_scores)
    if n < 2:
        return 0
    for i in range(n):
        for j in range(i + 1, n):
            diff = abs(vendor_scores[i] - vendor_scores[j])
            if diff <= 5:
                corroboration += 3
            elif diff <= 15:
                corroboration += 2
            elif diff <= 25:
                pass
            elif diff <= 40:
                corroboration -= 2
            else:
                corroboration -= 5
    return corroboration


# ── Case 3 Step 2+3+4: Full Multi-Source Aggregation (Section 2.4) ───────────
def compute_multi_source_confidence(
    vendor_scores:  list[int],
    reliabilities:  list[float],
    days_ago_list:  Optional[list[float]] = None,
) -> int:
    """
    Section 2.4 — Full multi-vendor confidence aggregation (4 steps).

    Step 1: weight_i = reliability_i × recency_factor(daysAgo_i)
    Step 2: weighted_avg = Σ(score_i × weight_i) / Σ(weight_i)
    Step 3: corroboration = pairwise agreement/disagreement matrix
    Step 4: final = clamp(weighted_avg + corroboration, 0, 100)

    Document worked example (Section 2.6 edge case):
        CrowdStrike: score=40,  reliability=0.95, weight≈0.945
        TwitterBot:  score=95,  reliability=0.25, weight≈0.250
        AlienVault:  score=55,  reliability=0.75, weight≈0.748
        weighted_avg ≈ 52.8
        corroboration: CS vs Bot diff=55 → -5, CS vs AV diff=15 → +2, Bot vs AV diff=40 → -2
        net corroboration = -5
        final = 52.8 + (-5) = 47.8 → ~48  (bot's high score nearly ignored ✓)
    """
    if not vendor_scores or not reliabilities:
        return 0
    if len(vendor_scores) != len(reliabilities):
        raise ValueError("vendor_scores and reliabilities must be same length")

    if days_ago_list is None:
        days_ago_list = [0.0] * len(vendor_scores)

    weights = [
        vendor_weight(r, d)
        for r, d in zip(reliabilities, days_ago_list)
    ]

    weight_total = sum(weights)
    if weight_total == 0:
        return 0

    weighted_sum = sum(s * w for s, w in zip(vendor_scores, weights))
    weighted_avg = weighted_sum / weight_total

    corroboration = calculate_multi_vendor_corroboration(vendor_scores)
    result = weighted_avg + corroboration

    return int(max(0, min(100, round(result))))


# ═══════════════════════════════════════════════════════════════════════════════
#  SECTION 3 — THE DECAY ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

# ── Decay Rules per Observable Type (Section 3.4) ────────────────────────────
# Document table:
#   Observable      Lifetime    decayPound    Revoke At
#   IP, URL          60 days      0.55        score < 20
#   Domain Name     300 days      0.70        score < 20
#   File Hash       500 days      0.30        score < 20

DECAY_RULES: dict[str, dict] = {
    "ip:port":        {"lifetime": 60,  "decay_pound": 0.55, "revoke_at": 20},
    "url":            {"lifetime": 60,  "decay_pound": 0.55, "revoke_at": 20},
    "domain":         {"lifetime": 300, "decay_pound": 0.70, "revoke_at": 20},
    "sha256_hash":    {"lifetime": 500, "decay_pound": 0.30, "revoke_at": 20},
    "md5_hash":       {"lifetime": 500, "decay_pound": 0.30, "revoke_at": 20},
    "sha1_hash":      {"lifetime": 500, "decay_pound": 0.30, "revoke_at": 20},
    "ssl_fingerprint":{"lifetime": 300, "decay_pound": 0.70, "revoke_at": 20},
}

# Default rule when ioc_type is unknown
DEFAULT_DECAY_RULE = {"lifetime": 60, "decay_pound": 0.55, "revoke_at": 20}


def misp_decay_score(
    initial_score: float,
    days_elapsed: float,
    lifetime: int,
    decay_pound: float,
) -> float:
    """
    Section 3.2 — MISP Polynomial Decay Formula (exact as stated in document).

    Document formula:
        score = initialScore × (1 − (daysElapsed / lifetime)^(1 / (3.0 × decayPound)))

    Variables:
        initialScore  = score at last aggregation
        daysElapsed   = days since last aggregation
        lifetime      = total days until score reaches 0
        decayPound    = curve shape parameter (0.30 slow→fast, 0.70 fast→slow)

    Returns a float; caller should round() as needed.
    """
    if days_elapsed <= 0:
        return float(initial_score)
    if days_elapsed >= lifetime:
        return 0.0

    exponent = 1.0 / (3.0 * decay_pound)
    ratio    = days_elapsed / lifetime
    return float(initial_score) * max(0.0, 1.0 - ratio ** exponent)


def apply_time_decay(
    initial_score: int,
    first_seen: Optional[datetime],
    ioc_type: Optional[str] = None,
    now: Optional[datetime] = None,
) -> int:
    """
    Apply MISP polynomial decay to a confidence/risk score.

    Returns the decayed score as integer [0, 100].
    If first_seen is None, returns initial_score unchanged.
    """
    if first_seen is None:
        return initial_score

    if now is None:
        now = datetime.now(timezone.utc)
    if first_seen.tzinfo is None:
        first_seen = first_seen.replace(tzinfo=timezone.utc)

    days = max(0.0, (now - first_seen).total_seconds() / 86400.0)
    rule = DECAY_RULES.get(ioc_type or "", DEFAULT_DECAY_RULE)

    decayed = misp_decay_score(
        initial_score=initial_score,
        days_elapsed=days,
        lifetime=rule["lifetime"],
        decay_pound=rule["decay_pound"],
    )
    return int(max(0, min(100, round(decayed))))


def is_revoked(decayed_score: int, ioc_type: Optional[str] = None) -> bool:
    """
    Section 3.6 — Check if an IOC should be auto-revoked.
    Document says: auto-revoke when score drops below 20.
    """
    rule = DECAY_RULES.get(ioc_type or "", DEFAULT_DECAY_RULE)
    return decayed_score < rule["revoke_at"]


def days_until_revoke(
    initial_score: int,
    ioc_type: Optional[str] = None,
) -> Optional[int]:
    """
    Calculate how many days until this IOC's score drops below the revoke threshold.
    Returns None if it will never reach revoke within the lifetime.
    """
    rule = DECAY_RULES.get(ioc_type or "", DEFAULT_DECAY_RULE)
    lifetime    = rule["lifetime"]
    decay_pound = rule["decay_pound"]
    revoke_at   = rule["revoke_at"]

    for day in range(lifetime + 1):
        score = misp_decay_score(initial_score, day, lifetime, decay_pound)
        if score <= revoke_at:
            return day
    return None


# ═══════════════════════════════════════════════════════════════════════════════
#  COMPOSITE RISK SCORING (platform-level formula)
# ═══════════════════════════════════════════════════════════════════════════════




def compute_confidence(
    base_confidence: int,
    *,
    source_weight: float = 1.0,
    has_malware_family: bool = False,
    has_tags: bool = False,
    is_active: bool = True,
    cross_source_count: int = 1,
) -> int:
    """Weighted confidence — backward-compatible wrapper for main.py."""
    adjusted = base_confidence * source_weight
    bonus = 0
    if has_malware_family:
        bonus += 5
    if has_tags:
        bonus += 3
    if cross_source_count >= 2:
        bonus += cross_source_boost(cross_source_count)
    active_penalty = 0 if is_active else -20
    raw = adjusted + bonus + active_penalty
    return int(max(0, min(100, round(raw))))


def cross_source_boost(cross_source_count: int) -> int:
    """Logarithmic cross-source bonus, capped at 20 pts."""
    if cross_source_count <= 1:
        return 0
    return int(min(20, round(10.0 * math.log2(cross_source_count))))


def normalise_threatfox_conf(raw: int) -> int:
    """
    ThreatFox publishes confidence as 25/50/75/100.
    Map to UTIX continuous scale (same as binary_vendor_confidence for ThreatFox=0.85).
    """
    _MAP = {25: 55, 50: 68, 75: 79, 100: 82}
    # ^ These now match binary_vendor_confidence("threatfox") = 65+(0.85*20)=82
    if raw in _MAP:
        return _MAP[raw]
    return binary_vendor_confidence("threatfox")




def source_weight(source_name: str) -> float:
    """Return reliability weight for use in compute_confidence()."""
    rel = get_reliability(source_name)
    return rel if rel > 0 else 0.80


def days_since(dt: Optional[datetime], now: Optional[datetime] = None) -> Optional[float]:
    """Return days elapsed since dt."""
    if dt is None:
        return None
    if now is None:
        now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0.0, (now - dt).total_seconds() / 86400.0)