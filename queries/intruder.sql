-- name: CreateIntruderAttack :one
INSERT INTO intruder_attacks (id, project_id, name, raw_template, config, origin, position)
VALUES ($1, $2, $3, $4, $5, $6,
    COALESCE((SELECT max(position) + 1 FROM intruder_attacks WHERE project_id = $2), 0))
RETURNING *;

-- name: ListIntruderAttacks :many
SELECT a.*,
    (SELECT count(*) FROM intruder_results r WHERE r.attack_id = a.id)::bigint AS result_count
FROM intruder_attacks a
WHERE a.project_id = $1
ORDER BY a.position, a.created_at;

-- name: GetIntruderAttack :one
SELECT * FROM intruder_attacks WHERE id = $1;

-- name: UpdateIntruderAttack :one
UPDATE intruder_attacks SET
    name = $2, raw_template = $3, config = $4, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteIntruderAttack :execrows
DELETE FROM intruder_attacks WHERE id = $1;

-- name: SetIntruderStatus :exec
UPDATE intruder_attacks SET status = $2, error = $3, updated_at = now() WHERE id = $1;

-- name: StartIntruderRun :exec
UPDATE intruder_attacks SET
    status = 'running', total = $2, match_names = $3, extract_names = $4,
    sent = 0, errors = 0, error = '', started_at = now(), finished_at = NULL, updated_at = now()
WHERE id = $1;

-- name: UpdateIntruderProgress :exec
UPDATE intruder_attacks SET sent = $2, errors = $3, updated_at = now() WHERE id = $1;

-- name: FinishIntruderAttack :exec
UPDATE intruder_attacks SET
    status = $2, sent = $3, errors = $4, error = $5, finished_at = now(), updated_at = now()
WHERE id = $1;

-- name: InterruptRunningIntruder :exec
UPDATE intruder_attacks SET status = 'interrupted', updated_at = now()
WHERE status IN ('running', 'paused');

-- name: DeleteIntruderResults :exec
DELETE FROM intruder_results WHERE attack_id = $1;

-- name: MaxIntruderIdx :one
SELECT COALESCE(max(idx), -1)::bigint FROM intruder_results WHERE attack_id = $1;

-- name: GetIntruderResult :one
SELECT * FROM intruder_results WHERE attack_id = $1 AND idx = $2;

-- name: InsertIntruderResults :copyfrom
INSERT INTO intruder_results (
    attack_id, idx, payloads, status, length, words, lines, duration_ms, error,
    matches, extracts, anomaly, redirects, final_url, raw_request,
    response_headers, response_body, response_body_truncated
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18);
