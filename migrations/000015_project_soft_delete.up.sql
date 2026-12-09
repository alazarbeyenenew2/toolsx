-- Deleting a large project (tens of thousands of endpoints, ~1M source rows)
-- through ON DELETE CASCADE runs the cascades row by row and takes minutes,
-- far beyond the HTTP request timeout, so the delete never completed. Projects
-- are now hidden immediately via deleted_at and purged in the background with
-- set-based deletes (see project.Service.purge).
ALTER TABLE projects ADD COLUMN deleted_at TIMESTAMPTZ;

-- These ON DELETE SET NULL foreign keys had no index, so every deleted
-- endpoint forced a sequential scan of each table.
CREATE INDEX IF NOT EXISTS idx_proxy_history_endpoint ON proxy_history (endpoint_id);
CREATE INDEX IF NOT EXISTS idx_repeater_runs_endpoint ON repeater_runs (endpoint_id);
CREATE INDEX IF NOT EXISTS idx_findings_endpoint ON findings (endpoint_id);
