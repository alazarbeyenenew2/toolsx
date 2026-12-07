-- Proxy history: bounded bodies stored inline (BYTEA, capped by the
-- application's retention limit) plus flags used by the history UI.
ALTER TABLE proxy_history
    DROP COLUMN request_body_reference,
    DROP COLUMN response_body_reference,
    ADD COLUMN source TEXT NOT NULL DEFAULT 'proxy',
    ADD COLUMN host TEXT NOT NULL DEFAULT '',
    ADD COLUMN tls BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN tunneled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN in_scope BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN intercepted BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN modified BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN request_body BYTEA NOT NULL DEFAULT ''::bytea,
    ADD COLUMN request_body_truncated BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN request_size BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN response_body BYTEA NOT NULL DEFAULT ''::bytea,
    ADD COLUMN response_body_truncated BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN response_size BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN content_type TEXT NOT NULL DEFAULT '',
    ADD COLUMN error TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_proxy_history_host ON proxy_history(project_id, host);

-- Proxy discoveries have no scan (scan_id NULL); treat NULLs as equal so a
-- source is recorded once instead of on every request.
ALTER TABLE endpoint_sources DROP CONSTRAINT endpoint_sources_endpoint_id_scan_id_source_type_source_url_key;
ALTER TABLE endpoint_sources ADD CONSTRAINT endpoint_sources_unique
    UNIQUE NULLS NOT DISTINCT (endpoint_id, scan_id, source_type, source_url);
