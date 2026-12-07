-- name: CreateRepeaterTab :one
INSERT INTO repeater_tabs (id, project_id, name, raw_request, follow_redirects, origin, position)
VALUES ($1, $2, $3, $4, $5, $6,
    COALESCE((SELECT max(position) + 1 FROM repeater_tabs WHERE project_id = $2), 0))
RETURNING *;

-- name: ListRepeaterTabs :many
SELECT t.*,
    (SELECT count(*) FROM repeater_runs r WHERE r.tab_id = t.id)::bigint AS run_count
FROM repeater_tabs t
WHERE t.project_id = $1
ORDER BY t.position, t.created_at;

-- name: GetRepeaterTab :one
SELECT * FROM repeater_tabs WHERE id = $1;

-- name: UpdateRepeaterTab :one
UPDATE repeater_tabs SET
    name = $2, raw_request = $3, follow_redirects = $4, position = $5, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteRepeaterTab :execrows
DELETE FROM repeater_tabs WHERE id = $1;

-- name: InsertRepeaterRun :one
INSERT INTO repeater_runs (
    id, tab_id, raw_request, final_url, redirects, status, response_headers, response_body,
    response_body_truncated, response_size, duration_ms, error, endpoint_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING *;

-- name: ListRepeaterRuns :many
SELECT id, tab_id, raw_request, final_url, redirects, status, response_headers, ''::bytea AS response_body,
    response_body_truncated, response_size, duration_ms, error, endpoint_id, created_at
FROM repeater_runs WHERE tab_id = $1 ORDER BY created_at DESC LIMIT $2;

-- name: GetRepeaterRun :one
SELECT * FROM repeater_runs WHERE id = $1;

-- name: PruneRepeaterRuns :exec
-- Keep the newest $2 runs of a tab.
DELETE FROM repeater_runs d WHERE d.tab_id = sqlc.arg(tab_id)::uuid AND d.id NOT IN (
    SELECT k.id FROM repeater_runs k WHERE k.tab_id = sqlc.arg(tab_id)::uuid ORDER BY k.created_at DESC LIMIT sqlc.arg(keep)::int);
