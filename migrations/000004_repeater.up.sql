-- Repeater: editable request tabs per project and their send history.
CREATE TABLE repeater_tabs (
    id               UUID PRIMARY KEY,
    project_id       UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    raw_request      TEXT NOT NULL DEFAULT '',
    follow_redirects BOOLEAN NOT NULL DEFAULT false,
    origin           TEXT NOT NULL DEFAULT '',  -- history | endpoint | intercept | manual
    position         INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_repeater_tabs_project ON repeater_tabs(project_id, position, created_at);

CREATE TABLE repeater_runs (
    id                      UUID PRIMARY KEY,
    tab_id                  UUID NOT NULL REFERENCES repeater_tabs(id) ON DELETE CASCADE,
    raw_request             TEXT NOT NULL,
    final_url               TEXT NOT NULL DEFAULT '',
    redirects               INTEGER NOT NULL DEFAULT 0,
    status                  INTEGER,
    response_headers        JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_body           BYTEA NOT NULL DEFAULT ''::bytea,
    response_body_truncated BOOLEAN NOT NULL DEFAULT false,
    response_size           BIGINT NOT NULL DEFAULT 0,
    duration_ms             INTEGER NOT NULL DEFAULT 0,
    error                   TEXT NOT NULL DEFAULT '',
    endpoint_id             UUID REFERENCES endpoints(id) ON DELETE SET NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_repeater_runs_tab ON repeater_runs(tab_id, created_at DESC);
