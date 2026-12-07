-- name: CreateWordlist :one
INSERT INTO wordlists (id, name, description, entry_count, size_bytes, content)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, name, description, entry_count, size_bytes, created_at;

-- name: ListWordlists :many
SELECT id, name, description, entry_count, size_bytes, created_at
FROM wordlists ORDER BY created_at DESC;

-- name: GetWordlist :one
SELECT * FROM wordlists WHERE id = $1;

-- name: DeleteWordlist :execrows
DELETE FROM wordlists WHERE id = $1;
