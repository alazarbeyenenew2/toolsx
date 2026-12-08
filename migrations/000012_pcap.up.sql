-- Packet capture analyses: one row per uploaded pcap/pcapng, holding the
-- analysis summary (hosts, protocols, DNS/HTTP/TLS records, credentials and
-- automatic insights) as JSON. The capture itself and the per-packet index
-- live on disk under the configured data directory, keyed by this id.
CREATE TABLE pcap_analyses (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_name   TEXT NOT NULL DEFAULT '',
    size_bytes  BIGINT NOT NULL DEFAULT 0,
    sha256      TEXT NOT NULL DEFAULT '',
    packets     INTEGER NOT NULL DEFAULT 0,
    duration    DOUBLE PRECISION NOT NULL DEFAULT 0,
    result      JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_pcap_analyses_project ON pcap_analyses(project_id, created_at DESC);
