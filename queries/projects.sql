-- name: CreateProject :one
INSERT INTO projects (id, name, description)
VALUES ($1, $2, $3)
RETURNING *;

-- name: ListProjects :many
SELECT * FROM projects WHERE deleted_at IS NULL ORDER BY created_at DESC;

-- name: GetProject :one
SELECT * FROM projects WHERE id = $1 AND deleted_at IS NULL;

-- name: MarkProjectDeleted :execrows
UPDATE projects SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL;

-- name: ListDeletedProjectIDs :many
SELECT id FROM projects WHERE deleted_at IS NOT NULL;

-- Purge steps for a soft-deleted project. Child rows are removed with
-- set-based deletes first so the final DELETE's cascades find nothing.

-- name: PurgeProjectSourcesByScan :exec
DELETE FROM endpoint_sources WHERE scan_id IN (SELECT id FROM scans WHERE project_id = $1);

-- name: PurgeProjectSourcesByEndpoint :exec
DELETE FROM endpoint_sources WHERE endpoint_id IN (SELECT id FROM endpoints WHERE project_id = $1);

-- name: PurgeProjectObservations :exec
DELETE FROM endpoint_observations WHERE endpoint_id IN (SELECT id FROM endpoints WHERE project_id = $1);

-- name: PurgeProjectFormFields :exec
DELETE FROM form_fields WHERE form_id IN (
    SELECT f.id FROM forms f JOIN endpoints e ON e.id = f.endpoint_id WHERE e.project_id = $1);

-- name: PurgeProjectForms :exec
DELETE FROM forms WHERE endpoint_id IN (SELECT id FROM endpoints WHERE project_id = $1);

-- name: PurgeProjectParameters :exec
DELETE FROM endpoint_parameters WHERE endpoint_id IN (SELECT id FROM endpoints WHERE project_id = $1);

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
