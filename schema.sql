-- ============================================================
--  Unified Threat Intelligence Database
--  Covers: ThreatFox + abuse.ch + VirusTotal
--  Run: psql -U postgres -f schema.sql
-- ============================================================

CREATE DATABASE threat_intel;
\c threat_intel;

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ── 1. Sources (one row per connector) ───────────────────────
CREATE TABLE sources (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    name        TEXT    NOT NULL UNIQUE,
    type        TEXT    NOT NULL CHECK (type IN ('threatfox', 'abusech', 'virustotal')),
    base_url    TEXT,
    status      TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'error')),
    last_run    TIMESTAMP,
    run_count   INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── 2. IOCs (unified across all connectors) ──────────────────
CREATE TABLE iocs (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    source_id       UUID    NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    ioc_value       TEXT    NOT NULL,
    ioc_type        TEXT    NOT NULL CHECK (ioc_type IN ('ip:port', 'domain', 'url', 'md5_hash', 'sha1_hash', 'sha256_hash', 'ssl_fingerprint')),
    threat_type     TEXT,
    confidence      INTEGER CHECK (confidence BETWEEN 0 AND 100),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    reporter        TEXT,
    tags            TEXT[],
    country         TEXT,
    first_seen      TIMESTAMP,
    last_seen       TIMESTAMP,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW(),
    UNIQUE (source_id, ioc_value, ioc_type)
);

-- ── 3. Malware families ──────────────────────────────────────
CREATE TABLE malware_families (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    name        TEXT    NOT NULL UNIQUE,
    aliases     TEXT[],
    category    TEXT,
    tags        TEXT[],
    created_at  TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── 4. IOC ↔ Malware link ────────────────────────────────────
CREATE TABLE ioc_malware (
    ioc_id      UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    malware_id  UUID    NOT NULL REFERENCES malware_families(id) ON DELETE CASCADE,
    confidence  INTEGER CHECK (confidence BETWEEN 0 AND 100),
    PRIMARY KEY (ioc_id, malware_id)
);

-- ── 5. ThreatFox specific data ───────────────────────────────
CREATE TABLE threatfox_data (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id      UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    tf_ioc_id   TEXT,
    malware_printable TEXT,
    malware_alias TEXT,
    threat_type TEXT,
    reporter    TEXT,
    reference   TEXT,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── 6. abuse.ch feeds ────────────────────────────────────────
-- URLhaus
CREATE TABLE abusech_urlhaus (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id      UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    url_status  TEXT    CHECK (url_status IN ('online', 'offline', 'unknown')),
    host        TEXT,
    threat      TEXT,
    reporter    TEXT,
    date_added  TIMESTAMP,
    created_at  TIMESTAMP NOT NULL DEFAULT NOW()
);

-- MalwareBazaar
CREATE TABLE abusech_malwarebazaar (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id          UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    sha256          TEXT    UNIQUE,
    sha1            TEXT,
    md5             TEXT,
    file_type       TEXT,
    file_size       BIGINT,
    mime_type       TEXT,
    malware_family  TEXT,
    reporter        TEXT,
    first_seen      TIMESTAMP,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

-- Feodo Tracker
CREATE TABLE abusech_feodo (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id          UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    ip_address      TEXT    NOT NULL,
    port            INTEGER,
    malware_family  TEXT,
    hostname        TEXT,
    asn             INTEGER,
    as_name         TEXT,
    country         TEXT,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    first_seen      TIMESTAMP,
    last_seen       TIMESTAMP,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

-- SSL Blacklist
CREATE TABLE abusech_sslbl (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id          UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    ssl_fingerprint TEXT    NOT NULL UNIQUE,
    subject_cn      TEXT,
    issuer_cn       TEXT,
    reason          TEXT,
    malware_family  TEXT,
    is_listed       BOOLEAN NOT NULL DEFAULT TRUE,
    date_added      TIMESTAMP,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── 7. VirusTotal specific data ──────────────────────────────
CREATE TABLE virustotal_reports (
    id                  UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    ioc_id              UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    resource_type       TEXT    NOT NULL CHECK (resource_type IN ('file', 'url', 'ip', 'domain')),
    malicious_count     INTEGER NOT NULL DEFAULT 0,
    harmless_count      INTEGER NOT NULL DEFAULT 0,
    suspicious_count    INTEGER NOT NULL DEFAULT 0,
    undetected_count    INTEGER NOT NULL DEFAULT 0,
    total_engines       INTEGER NOT NULL DEFAULT 0,
    scan_date           TIMESTAMP,
    created_at          TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE virustotal_engines (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    report_id       UUID    NOT NULL REFERENCES virustotal_reports(id) ON DELETE CASCADE,
    engine_name     TEXT    NOT NULL,
    category        TEXT    CHECK (category IN ('malicious', 'harmless', 'suspicious', 'undetected', 'timeout')),
    result          TEXT,
    engine_version  TEXT
);

CREATE TABLE virustotal_file_meta (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    report_id   UUID    NOT NULL REFERENCES virustotal_reports(id) ON DELETE CASCADE,
    md5         TEXT,
    sha1        TEXT,
    sha256      TEXT    UNIQUE,
    file_type   TEXT,
    file_size   BIGINT,
    magic       TEXT,
    names       TEXT[]
);

-- ── 8. STIX objects ──────────────────────────────────────────
CREATE TABLE stix_objects (
    id          UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    source_id   UUID    NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    ioc_id      UUID    REFERENCES iocs(id) ON DELETE SET NULL,
    stix_id     TEXT    NOT NULL UNIQUE,
    stix_type   TEXT    NOT NULL,
    stix_json   JSONB   NOT NULL,
    imported_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── 9. STIX bundles ──────────────────────────────────────────
CREATE TABLE stix_bundles (
    id              SERIAL  PRIMARY KEY,
    source_id       UUID    NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    bundle_json     JSONB   NOT NULL,
    object_count    INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

-- ── Indexes ──────────────────────────────────────────────────
CREATE INDEX idx_iocs_source        ON iocs(source_id);
CREATE INDEX idx_iocs_value         ON iocs(ioc_value);
CREATE INDEX idx_iocs_type          ON iocs(ioc_type);
CREATE INDEX idx_iocs_active        ON iocs(is_active);
CREATE INDEX idx_iocs_first_seen    ON iocs(first_seen);
CREATE INDEX idx_iocs_tags          ON iocs USING GIN(tags);
CREATE INDEX idx_malware_name       ON malware_families(name);
CREATE INDEX idx_stix_type          ON stix_objects(stix_type);
CREATE INDEX idx_stix_source        ON stix_objects(source_id);
CREATE INDEX idx_stix_json          ON stix_objects USING GIN(stix_json);
CREATE INDEX idx_vt_malicious       ON virustotal_reports(malicious_count);
CREATE INDEX idx_feodo_ip           ON abusech_feodo(ip_address);
CREATE INDEX idx_feodo_active       ON abusech_feodo(is_active);
CREATE INDEX idx_mb_sha256          ON abusech_malwarebazaar(sha256);
CREATE INDEX idx_urlhaus_status     ON abusech_urlhaus(url_status);

-- ── Seed sources ─────────────────────────────────────────────
INSERT INTO sources (name, type, base_url) VALUES
('ThreatFox',  'threatfox',   'https://threatfox.abuse.ch/export/csv/recent/'),
('abuse.ch',   'abusech',     'https://abuse.ch'),
('VirusTotal', 'virustotal',  'https://www.virustotal.com/api/v3');

\echo '✓ Unified threat_intel database created successfully'

-- ── 10. Risk score columns (added by scoring formula implementation) ──────────
-- Run this ALTER block against an existing DB; it's a no-op if columns exist.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name='iocs' AND column_name='risk_score'
    ) THEN
        ALTER TABLE iocs ADD COLUMN risk_score INTEGER DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100);
        ALTER TABLE iocs ADD COLUMN severity    TEXT    DEFAULT 'INFORMATIONAL'
            CHECK (severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL'));
        ALTER TABLE iocs ADD COLUMN decayed_confidence INTEGER DEFAULT NULL
            CHECK (decayed_confidence BETWEEN 0 AND 100);
        COMMENT ON COLUMN iocs.risk_score IS
            'Composite risk [0-100]: type_base × threat_weight × conf_factor × active × cross_source × time_decay';
        COMMENT ON COLUMN iocs.severity IS
            'Human label derived from risk_score: INFORMATIONAL/LOW/MEDIUM/HIGH/CRITICAL';
        COMMENT ON COLUMN iocs.decayed_confidence IS
            'Confidence after exponential time-decay applied (NULL = not yet computed)';
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_iocs_risk_score ON iocs(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_iocs_severity   ON iocs(severity);

-- ── Convenience view: enriched IOC with risk ──────────────────────────────────
CREATE OR REPLACE VIEW v_ioc_risk AS
SELECT
    i.id,
    i.ioc_value,
    i.ioc_type,
    i.threat_type,
    i.confidence,
    i.decayed_confidence,
    i.risk_score,
    i.severity,
    i.is_active,
    i.tags,
    i.country,
    i.first_seen,
    i.last_seen,
    i.created_at,
    s.name          AS source,
    s.type          AS source_type,
    mf.name         AS malware_family,
    im.confidence   AS malware_link_confidence
FROM iocs i
JOIN  sources          s   ON s.id  = i.source_id
LEFT JOIN ioc_malware  im  ON im.ioc_id     = i.id
LEFT JOIN malware_families mf ON mf.id      = im.malware_id
ORDER BY i.risk_score DESC NULLS LAST;

\echo '✓ Risk-score columns and v_ioc_risk view applied'
