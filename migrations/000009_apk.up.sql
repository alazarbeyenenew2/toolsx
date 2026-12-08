-- APK analyses: one row per uploaded Android package, holding the parsed
-- static-analysis result (manifest, components, certificate, package map,
-- endpoints and secrets) as JSON. The APK file itself is stored on disk only
-- when a decompiler is configured, keyed by this id.
CREATE TABLE apk_analyses (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_name   TEXT NOT NULL DEFAULT '',
    size_bytes  BIGINT NOT NULL DEFAULT 0,
    sha256      TEXT NOT NULL DEFAULT '',
    package     TEXT NOT NULL DEFAULT '',
    result      JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_apk_analyses_project ON apk_analyses(project_id, created_at DESC);
