-- Report notepad: findings and per-project report settings.
CREATE TABLE findings (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    seq         INTEGER NOT NULL,                 -- per-project number (F-001)
    title       TEXT NOT NULL,
    vuln_type   TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT 'medium',  -- critical|high|medium|low|info
    cvss_vector TEXT NOT NULL DEFAULT '',
    cvss_score  REAL,
    cwe         TEXT NOT NULL DEFAULT '',
    owasp       TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open',    -- open|confirmed|fixed|accepted|false_positive
    affected    TEXT NOT NULL DEFAULT '',        -- one asset/URL per line
    endpoint_id UUID REFERENCES endpoints(id) ON DELETE SET NULL,
    description TEXT NOT NULL DEFAULT '',
    impact      TEXT NOT NULL DEFAULT '',
    poc         TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    refs        TEXT NOT NULL DEFAULT '',        -- one reference per line
    evidence    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, seq)
);
CREATE INDEX idx_findings_project ON findings(project_id, seq);

CREATE TABLE report_settings (
    project_id        UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    title             TEXT NOT NULL DEFAULT '',
    client            TEXT NOT NULL DEFAULT '',
    prepared_by       TEXT NOT NULL DEFAULT '',
    start_date        TEXT NOT NULL DEFAULT '',
    end_date          TEXT NOT NULL DEFAULT '',
    version           TEXT NOT NULL DEFAULT '1.0',
    classification    TEXT NOT NULL DEFAULT 'Confidential',
    id_prefix         TEXT NOT NULL DEFAULT 'F',
    executive_summary TEXT NOT NULL DEFAULT '',
    methodology       TEXT NOT NULL DEFAULT '',
    scope_notes       TEXT NOT NULL DEFAULT '',
    include_fixed     BOOLEAN NOT NULL DEFAULT true,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
