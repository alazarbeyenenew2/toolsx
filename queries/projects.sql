-- name: CreateProject :one
INSERT INTO projects (id, name, description)
VALUES ($1, $2, $3)
RETURNING *;

-- name: ListProjects :many
SELECT * FROM projects ORDER BY created_at DESC;

-- name: GetProject :one
SELECT * FROM projects WHERE id = $1;

-- name: DeleteProject :execrows
DELETE FROM projects WHERE id = $1;

-- name: AddProjectScope :exec
INSERT INTO project_scopes (id, project_id, allowed_host, scope_type)
VALUES ($1, $2, $3, $4)
ON CONFLICT (project_id, allowed_host) DO UPDATE SET scope_type = EXCLUDED.scope_type;

-- name: ListProjectScopes :many
SELECT * FROM project_scopes WHERE project_id = $1 ORDER BY allowed_host;

-- name: ProjectSummary :one
SELECT
    (SELECT count(*) FROM endpoints e WHERE e.project_id = $1)::bigint AS endpoint_count,
    (SELECT count(*) FROM scans s WHERE s.project_id = $1)::bigint AS scan_count;
