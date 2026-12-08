-- Proxy match/replace rules, one ordered list per project. Rules are applied
-- by the proxy to requests and responses (headers, body, first line, params).
CREATE TABLE proxy_match_rules (
    project_id  UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    rules       JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
