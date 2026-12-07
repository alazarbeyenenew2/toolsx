-- Wordlists for content discovery (forced browsing) during spidering.
-- Entries are stored normalised, one per line; size is bounded by the API.
CREATE TABLE wordlists (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    entry_count INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    content     TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_wordlists_created ON wordlists(created_at DESC);
