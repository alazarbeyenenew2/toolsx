-- Network mapping: active host discovery and TCP port scans. One row per scan
-- (targets, options, progress) and one row per live host found, with its open
-- ports, service guesses and banners as JSON.
CREATE TABLE netmap_scans (
    id           UUID PRIMARY KEY,
    project_id   UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name         TEXT NOT NULL DEFAULT '',
    targets      TEXT NOT NULL,
    options      JSONB NOT NULL,
    status       TEXT NOT NULL,
    total_hosts  INTEGER NOT NULL DEFAULT 0,
    done_hosts   INTEGER NOT NULL DEFAULT 0,
    up_hosts     INTEGER NOT NULL DEFAULT 0,
    open_ports   INTEGER NOT NULL DEFAULT 0,
    error        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX idx_netmap_scans_project ON netmap_scans(project_id, created_at DESC);

CREATE TABLE netmap_hosts (
    scan_id     UUID NOT NULL REFERENCES netmap_scans(id) ON DELETE CASCADE,
    ip          TEXT NOT NULL,
    hostname    TEXT NOT NULL DEFAULT '',
    latency_ms  DOUBLE PRECISION NOT NULL DEFAULT 0,
    ports       JSONB NOT NULL DEFAULT '[]',
    found_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scan_id, ip)
);
