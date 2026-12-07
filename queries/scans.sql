-- name: CreateScan :one
INSERT INTO scans (id, project_id, target_url, status, configuration)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetScan :one
SELECT * FROM scans WHERE id = $1;

-- name: ListScansByProject :many
SELECT * FROM scans WHERE project_id = $1 ORDER BY created_at DESC LIMIT $2;

-- name: MarkScanStarted :exec
UPDATE scans SET status = 'running', started_at = now() WHERE id = $1;

-- name: UpdateScanStatus :exec
UPDATE scans SET status = $2 WHERE id = $1;

-- name: FinishScan :exec
UPDATE scans
SET status = $2, error = $3, statistics = $4, completed_at = now()
WHERE id = $1;

-- name: SaveScanStatistics :exec
UPDATE scans SET statistics = $2 WHERE id = $1;

-- name: MarkInterruptedScans :execrows
-- Scans left running/paused by a previous process cannot be resumed after a
-- restart because the in-memory queue is gone; mark them as interrupted.
UPDATE scans
SET status = 'interrupted', completed_at = now(),
    error = 'application restarted while scan was active'
WHERE status IN ('pending', 'queued', 'running', 'paused');

-- name: InsertScanEvent :exec
INSERT INTO scan_events (scan_id, event_type, payload) VALUES ($1, $2, $3);

-- name: ListScanEvents :many
SELECT * FROM scan_events
WHERE scan_id = $1 AND id > $2
ORDER BY id
LIMIT $3;

-- name: ListProjectTargets :many
-- One row per distinct target URL with its latest scan and totals.
SELECT DISTINCT ON (s.target_url)
    s.target_url,
    s.id AS latest_scan_id,
    s.status AS latest_status,
    s.created_at AS latest_at,
    (SELECT count(*) FROM scans s2 WHERE s2.project_id = s.project_id AND s2.target_url = s.target_url)::bigint AS scan_count,
    (SELECT count(DISTINCT es.endpoint_id) FROM endpoint_sources es
        JOIN scans s3 ON s3.id = es.scan_id
        WHERE s3.project_id = s.project_id AND s3.target_url = s.target_url)::bigint AS endpoint_count
FROM scans s
WHERE s.project_id = $1
ORDER BY s.target_url, s.created_at DESC;
