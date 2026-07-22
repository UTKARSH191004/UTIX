-- ============================================================
--  UTIX v2 migration
--  Adds: cross-source corroboration columns, unified IOC view,
--        local log-match tables.
--  Run:  psql -U postgres -d threat_intel -f migrations/utix_v2.sql
--  Safe to run multiple times (idempotent).
-- ============================================================

-- ── 1. Corroboration columns on iocs ─────────────────────────
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name='iocs' AND column_name='corroborated_confidence'
    ) THEN
        ALTER TABLE iocs ADD COLUMN corroborated_confidence INTEGER DEFAULT NULL
            CHECK (corroborated_confidence BETWEEN 0 AND 100);
        ALTER TABLE iocs ADD COLUMN source_count INTEGER NOT NULL DEFAULT 1;
        COMMENT ON COLUMN iocs.corroborated_confidence IS
            'Multi-source weighted-average + corroboration score (Section 2.4). NULL = single-source.';
        COMMENT ON COLUMN iocs.source_count IS
            'How many distinct sources reported this (ioc_value, ioc_type).';
    END IF;
END $$;

-- decayed_confidence / risk_score may be missing on DBs created before
-- the section-10 block of schema.sql ran — add defensively.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name='iocs' AND column_name='decayed_confidence'
    ) THEN
        ALTER TABLE iocs ADD COLUMN decayed_confidence INTEGER DEFAULT NULL
            CHECK (decayed_confidence BETWEEN 0 AND 100);
    END IF;
END $$;

-- ── 2. Unified (deduplicated) IOC view ────────────────────────
-- One row per (ioc_value, ioc_type) regardless of how many sources
-- reported it.  This is the entity a defender cares about.
CREATE OR REPLACE VIEW v_ioc_unified AS
SELECT
    i.ioc_value,
    i.ioc_type,
    COUNT(DISTINCT i.source_id)                          AS source_count,
    ARRAY_AGG(DISTINCT s.name ORDER BY s.name)           AS sources,
    MAX(i.confidence)                                    AS max_confidence,
    MAX(i.corroborated_confidence)                       AS corroborated_confidence,
    MAX(i.decayed_confidence)                            AS decayed_confidence,
    BOOL_OR(i.is_active)                                 AS is_active,
    MIN(i.first_seen)                                    AS first_seen,
    MAX(i.last_seen)                                     AS last_seen
FROM iocs i
JOIN sources s ON s.id = i.source_id
GROUP BY i.ioc_value, i.ioc_type;

CREATE INDEX IF NOT EXISTS idx_iocs_value_type ON iocs(ioc_value, ioc_type);

-- ── 3. Local log-match tables (Pillar 3) ─────────────────────
CREATE TABLE IF NOT EXISTS match_jobs (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    label           TEXT,                       -- e.g. filename or "pasted text"
    total_lines     INTEGER NOT NULL DEFAULT 0,
    observables     INTEGER NOT NULL DEFAULT 0, -- extracted candidate count
    hits            INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS local_matches (
    id              UUID    PRIMARY KEY DEFAULT uuid_generate_v4(),
    job_id          UUID    NOT NULL REFERENCES match_jobs(id) ON DELETE CASCADE,
    ioc_id          UUID    NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    observable      TEXT    NOT NULL,           -- as it appeared in the log
    observable_type TEXT    NOT NULL,
    line_number     INTEGER,
    line_sample     TEXT,                       -- the (truncated) log line
    matched_at      TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_local_matches_job ON local_matches(job_id);
CREATE INDEX IF NOT EXISTS idx_local_matches_ioc ON local_matches(ioc_id);

\echo '✓ UTIX v2 migration applied'
