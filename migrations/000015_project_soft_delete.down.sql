DROP INDEX IF EXISTS idx_findings_endpoint;
DROP INDEX IF EXISTS idx_repeater_runs_endpoint;
DROP INDEX IF EXISTS idx_proxy_history_endpoint;
DELETE FROM projects WHERE deleted_at IS NOT NULL;
ALTER TABLE projects DROP COLUMN deleted_at;
