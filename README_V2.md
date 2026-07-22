# UTIX v2 — Explainable, Self-Aging Intelligence That Acts On Itself

UTIX is no longer just a feed aggregator. Version 2 adds the three
pillars that turn it from a data warehouse into a defense tool:

| Pillar | Feature | Where |
|---|---|---|
| 1 | **Score Provenance Card** — explainable, auditable confidence | `/api/provenance`, `provenance.py`, Actions page |
| 2 | **Self-cleaning exports** — EDL / Suricata / Snort / Sigma / STIX filtered by *decayed* confidence | `/api/export/<fmt>`, `exports.py` |
| 3 | **Local relevance matching** — cross-match YOUR logs against the IOC DB | `POST /api/match`, `logmatch.py` |
| — | Cross-source dedup + corroboration scoring | `corroborate.py`, `v_ioc_unified` |
| — | Secrets moved to environment / `.env`, optional API-key auth | `config.py`, `.env.example` |

Open **http://localhost:5000/actions** for the UI covering all three.

---

## Upgrading an existing install

```bash
# 1. Apply the v2 migration (idempotent, safe to re-run)
psql -U postgres -d threat_intel -f migrations/utix_v2.sql

# 2. Install/refresh dependencies
pip install -r requirements.txt

# 3. Configure secrets (NEVER hardcode again)
cp .env.example .env
#    → edit .env: DB password, VT key, OTX key

# 4. Backfill corroborated + decayed scores for existing data
python corroborate.py

# 5. Run as usual
python api.py          # dashboard + actions page + API
python scheduler.py    # background ingestion (auto-corroborates)
```

> **Important:** the OTX API key previously hardcoded in `main.py`
> has been removed from source. If that key was ever committed or
> shared, **rotate it** at otx.alienvault.com — treat it as burned.

---

## Pillar 1 — Score Provenance Card

Commercial TIPs give you a black-box number. UTIX shows its work.

```
GET /api/provenance?value=45.155.205.233:447
GET /api/provenance?id=<ioc-uuid>
```

Returns, for the IOC identity (all sightings of that value+type):

- every **source that vouched**, with reliability, recency factor
  (`max(0.1, 1 − daysAgo/365)`) and effective weight
- the **weighted average** and the pairwise **corroboration
  adjustment** (Section 2.4 agreement matrix)
- the **decay rule** applied (lifetime / decayPound / revoke-at)
- points already lost to decay, plus projected **half-life** and
  **auto-revocation calendar dates**

---

## Pillar 2 — Self-Cleaning Exports

Every export contains only **active, non-revoked** IOCs whose
**decayed** confidence ≥ threshold. Because decay runs continuously
(after every ingestion), stale IOCs drop out of the feed on their
own — *a blocklist that cleans itself*.

```
GET /api/export/edl-ip?min_confidence=70      # Palo Alto EDL / pfSense
GET /api/export/edl-domain
GET /api/export/edl-url
GET /api/export/suricata                      # IDS rules
GET /api/export/snort
GET /api/export/sigma                         # SIEM detections (YAML)
GET /api/export/stix                          # STIX 2.1 bundle (MISP/OpenCTI)
```

Defaults come from `UTIX_EXPORT_MIN_CONFIDENCE` / `UTIX_EXPORT_MAX_ITEMS`.

**Firewall setup examples**

- *Palo Alto*: Objects → External Dynamic Lists → type IP List →
  Source `http://<utix-host>:5000/api/export/edl-ip`
- *pfSense*: pfBlockerNG → IPv4 feed URL → same URL
- *Suricata*: `curl -o utix.rules 'http://…/api/export/suricata'` on a
  cron, then `suricata-update`.

---

## Pillar 3 — Match My Logs

```
POST /api/match
  multipart file field "file"          — or —
  JSON {"text": "...", "label": "dns.log"}

GET /api/matches       # audit trail of jobs + hits
```

The extractor handles IPv4, domains, URLs, MD5/SHA1/SHA256, skips
private/reserved IPs, and **refangs** defanged notation
(`hxxp://`, `1.2.3[.]4`, `evil[dot]com`). Hits are persisted in
`match_jobs` / `local_matches` so the SOC has a record.

The dashboard headline stops being "500,000 IOCs ingested" and starts
being "3 of your hosts talked to a Feodo C2 this week."

---

## Cross-source dedup & corroboration

The same IP reported by ThreatFox *and* Feodo Tracker is one threat
entity with two independent vouchers. `corroborate.py` groups IOCs by
`(ioc_value, ioc_type)`, computes the full Section-2.4 multi-vendor
score (reliability × recency weights → weighted avg → pairwise
corroboration matrix), applies MISP decay, and writes
`corroborated_confidence`, `decayed_confidence`, `source_count` back.
IOCs decayed below their revoke threshold are auto-deactivated.

Runs automatically after every ingestion (main.py and scheduler.py),
or on demand:

```
python corroborate.py            # everything
python corroborate.py --multi    # only multi-source groups (fast)
POST /api/recompute-corroboration
GET  /api/iocs-unified?multi_source=true   # deduped listing
```

---

## Security changes

- **No secrets in source.** DB password + API keys now come from the
  environment or `.env` (see `.env.example`); `.gitignore` excludes
  `.env` and `venv/`.
- **Optional API auth.** Set `UTIX_API_KEY=<random string>` and every
  `/api/*` request (except `/api/health`) must send it via the
  `X-API-Key` header or `?api_key=`. Leave unset for local dev.
- Fixed silent-overwrite duplicate keys and the `alientvault` typo in
  `scoring.py` source maps.

## New/changed files

```
config.py                    env-driven configuration
.env.example                 secrets template
migrations/utix_v2.sql       corroboration cols, unified view, match tables
corroborate.py               cross-source dedup + corroboration engine
provenance.py                score provenance card builder
exports.py                   EDL / Suricata / Snort / Sigma / STIX exporters
logmatch.py                  observable extraction + log matching
actions.html                 UI for pillars 1–3 (served at /actions)
api.py                       new endpoints + optional auth (modified)
main.py / scheduler.py       config-driven, auto-corroborate (modified)
scoring.py                   dict fixes (modified)
```
