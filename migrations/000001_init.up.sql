-- Initial schema for the Web Security Testing Workbench.

CREATE TABLE projects (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project_scopes (
    id           UUID PRIMARY KEY,
    project_id   UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    allowed_host TEXT NOT NULL,
    -- 'exact' matches the host only, 'subdomains' matches host and *.host
    scope_type   TEXT NOT NULL DEFAULT 'exact',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, allowed_host)
);
CREATE INDEX idx_project_scopes_project ON project_scopes(project_id);

CREATE TABLE scans (
    id            UUID PRIMARY KEY,
    project_id    UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    target_url    TEXT NOT NULL,
    status        TEXT NOT NULL,
    configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    statistics    JSONB NOT NULL DEFAULT '{}'::jsonb,
    error         TEXT NOT NULL DEFAULT '',
    started_at    TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scans_project ON scans(project_id, created_at DESC);

-- An endpoint is a unique (project, method, normalized URL). Observations are
-- stored separately and never overwritten; the last_* columns are a
-- denormalised summary of the latest observation used for fast filtering.
CREATE TABLE endpoints (
    id                        UUID PRIMARY KEY,
    project_id                UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    method                    TEXT NOT NULL DEFAULT 'GET',
    method_inferred           BOOLEAN NOT NULL DEFAULT false,
    normalized_url            TEXT NOT NULL,
    scheme                    TEXT NOT NULL,
    host                      TEXT NOT NULL,
    path                      TEXT NOT NULL,
    query                     TEXT NOT NULL DEFAULT '',
    has_query                 BOOLEAN NOT NULL DEFAULT false,
    has_body                  BOOLEAN NOT NULL DEFAULT false,
    classification            TEXT NOT NULL DEFAULT 'unknown',
    classification_confidence REAL NOT NULL DEFAULT 0,
    classification_override   TEXT,
    auth_status               TEXT NOT NULL DEFAULT 'unknown',
    last_status_code          INTEGER,
    last_content_type         TEXT NOT NULL DEFAULT '',
    last_request_size         BIGINT,
    last_response_size        BIGINT,
    last_response_time_ms     INTEGER,
    last_redirect_url         TEXT NOT NULL DEFAULT '',
    last_error                TEXT NOT NULL DEFAULT '',
    observation_count         INTEGER NOT NULL DEFAULT 0,
    first_source              TEXT NOT NULL DEFAULT '',
    last_observed_at          TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, method, normalized_url)
);
CREATE INDEX idx_endpoints_project ON endpoints(project_id);
CREATE INDEX idx_endpoints_normalized_url ON endpoints(normalized_url);
CREATE INDEX idx_endpoints_host ON endpoints(project_id, host);
CREATE INDEX idx_endpoints_classification ON endpoints(project_id, classification);
CREATE INDEX idx_endpoints_status ON endpoints(project_id, last_status_code);

CREATE TABLE endpoint_sources (
    id            UUID PRIMARY KEY,
    endpoint_id   UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    scan_id       UUID REFERENCES scans(id) ON DELETE SET NULL,
    source_type   TEXT NOT NULL,
    source_url    TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (endpoint_id, scan_id, source_type, source_url)
);
CREATE INDEX idx_endpoint_sources_endpoint ON endpoint_sources(endpoint_id);
CREATE INDEX idx_endpoint_sources_scan ON endpoint_sources(scan_id);

CREATE TABLE endpoint_observations (
    id                UUID PRIMARY KEY,
    endpoint_id       UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    scan_id           UUID REFERENCES scans(id) ON DELETE SET NULL,
    method            TEXT NOT NULL,
    url               TEXT NOT NULL,
    status_code       INTEGER,
    content_type      TEXT NOT NULL DEFAULT '',
    request_size      BIGINT NOT NULL DEFAULT 0,
    response_size     BIGINT NOT NULL DEFAULT 0,
    response_time_ms  INTEGER NOT NULL DEFAULT 0,
    redirect_url      TEXT NOT NULL DEFAULT '',
    error             TEXT NOT NULL DEFAULT '',
    request_headers   JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_headers  JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Bounded body excerpt; full bodies are never stored unbounded.
    response_body     TEXT NOT NULL DEFAULT '',
    body_truncated    BOOLEAN NOT NULL DEFAULT false,
    auth_context      TEXT NOT NULL DEFAULT '',
    observed_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_observations_endpoint ON endpoint_observations(endpoint_id, observed_at DESC);
CREATE INDEX idx_observations_scan ON endpoint_observations(scan_id);
CREATE INDEX idx_observations_status ON endpoint_observations(status_code);
CREATE INDEX idx_observations_observed_at ON endpoint_observations(observed_at);

CREATE TABLE endpoint_parameters (
    id                 UUID PRIMARY KEY,
    endpoint_id        UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    parameter_name     TEXT NOT NULL,
    parameter_location TEXT NOT NULL,
    parameter_type     TEXT NOT NULL DEFAULT '',
    required           BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (endpoint_id, parameter_name, parameter_location)
);

CREATE TABLE forms (
    id           UUID PRIMARY KEY,
    endpoint_id  UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    page_url     TEXT NOT NULL DEFAULT '',
    method       TEXT NOT NULL,
    action_url   TEXT NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (endpoint_id, page_url)
);

CREATE TABLE form_fields (
    id         UUID PRIMARY KEY,
    form_id    UUID NOT NULL REFERENCES forms(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    field_type TEXT NOT NULL DEFAULT '',
    required   BOOLEAN NOT NULL DEFAULT false,
    options    JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX idx_form_fields_form ON form_fields(form_id);

CREATE TABLE proxy_history (
    id                      UUID PRIMARY KEY,
    project_id              UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    endpoint_id             UUID REFERENCES endpoints(id) ON DELETE SET NULL,
    method                  TEXT NOT NULL,
    url                     TEXT NOT NULL,
    request_headers         JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_body_reference  TEXT NOT NULL DEFAULT '',
    response_status         INTEGER,
    response_headers        JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_body_reference TEXT NOT NULL DEFAULT '',
    duration_ms             INTEGER NOT NULL DEFAULT 0,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_proxy_history_project ON proxy_history(project_id, created_at DESC);

CREATE TABLE scan_events (
    id         BIGSERIAL PRIMARY KEY,
    scan_id    UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_scan_events_scan ON scan_events(scan_id, id);
