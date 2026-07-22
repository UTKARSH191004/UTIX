# Unified Threat Intelligence Connector

Combines **ThreatFox + abuse.ch + VirusTotal** into one PostgreSQL database.

---

## Project Structure

```
threat_intel_project/
├── main.py                  ← entry point
├── schema.sql               ← database schema (run this first)
├── requirements.txt         ← Python dependencies
└── connectors/
    ├── __init__.py
    ├── threatfox.py         ← ThreatFox connector
    ├── abusech.py           ← abuse.ch connector (URLhaus, MalwareBazaar, Feodo, SSLBL)
    └── virustotal.py        ← VirusTotal connector
```

---

## Setup

### Step 1 — Create the database
```bash
psql -U postgres -f schema.sql
```

### Step 2 — Install dependencies
```bash
python3 -m venv venv
source venv/bin/activate        # Mac/Linux
venv\Scripts\activate           # Windows
pip install -r requirements.txt
```

### Step 3 — Configure
Open `main.py` and update:
```python
DB_CONFIG = {
    "host":     "localhost",
    "port":     5432,            # use 5433 if that's your port
    "dbname":   "threat_intel",
    "user":     "postgres",
    "password": "your_password",
}
VT_API_KEY     = "your_virustotal_api_key"   # optional
RUN_VIRUSTOTAL = False                        # set True if you have a VT key
```

### Step 4 — Run
```bash
# Run all connectors
python3 main.py

# Run specific connector only
python3 main.py --threatfox
python3 main.py --abusech
python3 main.py --virustotal
```

---

## What each connector fetches

| Connector   | Feed                  | IOC Types                              |
|-------------|-----------------------|----------------------------------------|
| ThreatFox   | CSV feed              | IPs, domains, URLs, hashes             |
| abuse.ch    | URLhaus               | Malicious URLs                         |
| abuse.ch    | MalwareBazaar         | Malware file hashes (SHA256, MD5)      |
| abuse.ch    | Feodo Tracker         | Botnet C2 IPs and ports                |
| abuse.ch    | SSLBL                 | Malicious SSL fingerprints             |
| VirusTotal  | API v3                | File, URL, IP, domain scan reports     |

---

## Useful queries

```sql
-- All IOCs from all sources
SELECT s.name, i.ioc_value, i.ioc_type, i.confidence, i.first_seen
FROM iocs i JOIN sources s ON s.id = i.source_id
ORDER BY i.first_seen DESC LIMIT 50;

-- Count IOCs per source
SELECT s.name, COUNT(i.id) FROM sources s
LEFT JOIN iocs i ON i.source_id = s.id
GROUP BY s.name;

-- All malware families with IOC count
SELECT mf.name, COUNT(im.ioc_id) as ioc_count
FROM malware_families mf
JOIN ioc_malware im ON im.malware_id = mf.id
GROUP BY mf.name ORDER BY ioc_count DESC;

-- Active C2 IPs from Feodo
SELECT i.ioc_value, f.malware_family, f.first_seen
FROM abusech_feodo f JOIN iocs i ON i.id = f.ioc_id
WHERE f.is_active = TRUE;

-- VirusTotal high confidence detections
SELECT i.ioc_value, v.malicious_count, v.total_engines, v.scan_date
FROM virustotal_reports v JOIN iocs i ON i.id = v.ioc_id
WHERE v.malicious_count > 10 ORDER BY v.malicious_count DESC;
```

---

## VirusTotal API Key
Get a free key at [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us).
Free tier allows 4 requests/minute and 500 requests/day.
