ALTER TABLE endpoint_sources DROP CONSTRAINT endpoint_sources_unique;
ALTER TABLE endpoint_sources ADD CONSTRAINT endpoint_sources_endpoint_id_scan_id_source_type_source_url_key
    UNIQUE (endpoint_id, scan_id, source_type, source_url);
DROP INDEX IF EXISTS idx_proxy_history_host;
ALTER TABLE proxy_history
    DROP COLUMN source, DROP COLUMN host, DROP COLUMN tls, DROP COLUMN tunneled, DROP COLUMN in_scope,
    DROP COLUMN intercepted, DROP COLUMN modified, DROP COLUMN request_body, DROP COLUMN request_body_truncated,
    DROP COLUMN request_size, DROP COLUMN response_body, DROP COLUMN response_body_truncated,
    DROP COLUMN response_size, DROP COLUMN content_type, DROP COLUMN error,
    ADD COLUMN request_body_reference TEXT NOT NULL DEFAULT '',
    ADD COLUMN response_body_reference TEXT NOT NULL DEFAULT '';
