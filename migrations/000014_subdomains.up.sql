-- Subdomain discovery: certificate transparency plus DNS brute force. One
-- row per run and one row per discovered name.
CREATE TABLE subdomain_scans (
    id           UUID PRIMARY KEY,
    project_id   UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    domain       TEXT NOT NULL,
    options      JSONB NOT NULL,
    status       TEXT NOT NULL,
    total        INTEGER NOT NULL DEFAULT 0,
    done         INTEGER NOT NULL DEFAULT 0,
    found        INTEGER NOT NULL DEFAULT 0,
    wildcard_ips TEXT[] NOT NULL DEFAULT '{}',
    notes        TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
CREATE INDEX idx_subdomain_scans_project ON subdomain_scans(project_id, created_at DESC);

CREATE TABLE subdomain_results (
    scan_id   UUID NOT NULL REFERENCES subdomain_scans(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    ips       TEXT[] NOT NULL DEFAULT '{}',
    cname     TEXT NOT NULL DEFAULT '',
    sources   TEXT[] NOT NULL DEFAULT '{}',
    found_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scan_id, name)
);
