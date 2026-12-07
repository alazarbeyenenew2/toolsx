-- Testbench: a per-project triage worklist of URLs/requests suspected of one or
-- more vulnerability classes. Items capture the raw request so they can later be
-- sent to Repeater or Intruder, and carry triage status, severity and a note.
CREATE TABLE test_items (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name          TEXT NOT NULL DEFAULT '',
    method        TEXT NOT NULL DEFAULT '',
    url           TEXT NOT NULL DEFAULT '',
    raw_request   TEXT NOT NULL DEFAULT '',
    origin        TEXT NOT NULL DEFAULT 'manual',
    vulns         TEXT[] NOT NULL DEFAULT '{}',
    severity      TEXT NOT NULL DEFAULT 'medium',
    status        TEXT NOT NULL DEFAULT 'open',
    note          TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_test_items_project ON test_items(project_id, created_at DESC);
CREATE INDEX idx_test_items_vulns ON test_items USING GIN (vulns);
