-- Intruder: automated request-fuzzing attacks and their per-request results.
CREATE TABLE intruder_attacks (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'draft', -- draft|running|paused|finished|stopped|interrupted|failed
    raw_template  TEXT NOT NULL DEFAULT '',
    config        JSONB NOT NULL DEFAULT '{}'::jsonb,
    match_names   TEXT[] NOT NULL DEFAULT '{}',
    extract_names TEXT[] NOT NULL DEFAULT '{}',
    origin        TEXT NOT NULL DEFAULT 'manual',
    total         BIGINT NOT NULL DEFAULT 0,
    sent          BIGINT NOT NULL DEFAULT 0,
    errors        BIGINT NOT NULL DEFAULT 0,
    error         TEXT NOT NULL DEFAULT '',
    position      INTEGER NOT NULL DEFAULT 0,
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_intruder_attacks_project ON intruder_attacks(project_id, position, created_at);

CREATE TABLE intruder_results (
    attack_id               UUID NOT NULL REFERENCES intruder_attacks(id) ON DELETE CASCADE,
    idx                     BIGINT NOT NULL,
    payloads                TEXT[] NOT NULL DEFAULT '{}',
    status                  INTEGER,
    length                  BIGINT NOT NULL DEFAULT 0,
    words                   INTEGER NOT NULL DEFAULT 0,
    lines                   INTEGER NOT NULL DEFAULT 0,
    duration_ms             INTEGER NOT NULL DEFAULT 0,
    error                   TEXT NOT NULL DEFAULT '',
    matches                 BOOLEAN[] NOT NULL DEFAULT '{}',
    extracts                TEXT[] NOT NULL DEFAULT '{}',
    anomaly                 INTEGER NOT NULL DEFAULT 0,
    redirects               INTEGER NOT NULL DEFAULT 0,
    final_url               TEXT NOT NULL DEFAULT '',
    raw_request             TEXT NOT NULL DEFAULT '',
    response_headers        JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_body           BYTEA NOT NULL DEFAULT ''::bytea,
    response_body_truncated BOOLEAN NOT NULL DEFAULT false,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (attack_id, idx)
);
-- Sorting/filtering lives behind the attack id; these cover the common sorts.
CREATE INDEX idx_intruder_results_status ON intruder_results(attack_id, status);
CREATE INDEX idx_intruder_results_length ON intruder_results(attack_id, length);
CREATE INDEX idx_intruder_results_anomaly ON intruder_results(attack_id, anomaly DESC);
