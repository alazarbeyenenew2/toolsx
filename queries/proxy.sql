-- name: InsertProxyHistory :exec
INSERT INTO proxy_history (
    id, project_id, endpoint_id, source, method, url, host, tls, tunneled, in_scope, intercepted, modified,
    request_headers, request_body, request_body_truncated, request_size,
    response_status, response_headers, response_body, response_body_truncated, response_size,
    content_type, duration_ms, error, created_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
    $13, $14, $15, $16,
    $17, $18, $19, $20, $21,
    $22, $23, $24, $25
);

-- name: GetProxyHistory :one
SELECT * FROM proxy_history WHERE id = $1;

-- name: ClearProxyHistory :execrows
DELETE FROM proxy_history WHERE project_id = $1;
