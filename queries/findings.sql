-- name: CreateFinding :one
INSERT INTO findings (
    id, project_id, seq, title, vuln_type, severity, cvss_vector, cvss_score, cwe, owasp, status,
    affected, endpoint_id, description, impact, poc, remediation, refs, evidence
) VALUES (
    $1, $2, COALESCE((SELECT max(seq) + 1 FROM findings WHERE project_id = $2), 1),
    $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
)
RETURNING *;

-- name: ListFindings :many
SELECT * FROM findings WHERE project_id = $1 ORDER BY seq;

-- name: GetFinding :one
SELECT * FROM findings WHERE id = $1;

-- name: UpdateFinding :one
UPDATE findings SET
    title = $2, vuln_type = $3, severity = $4, cvss_vector = $5, cvss_score = $6, cwe = $7, owasp = $8,
    status = $9, affected = $10, endpoint_id = $11, description = $12, impact = $13, poc = $14,
    remediation = $15, refs = $16, evidence = $17, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteFinding :execrows
DELETE FROM findings WHERE id = $1;

-- name: GetReportSettings :one
SELECT * FROM report_settings WHERE project_id = $1;

-- name: UpsertReportSettings :one
INSERT INTO report_settings (
    project_id, title, client, prepared_by, start_date, end_date, version, classification, id_prefix,
    executive_summary, methodology, scope_notes, include_fixed, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now())
ON CONFLICT (project_id) DO UPDATE SET
    title = EXCLUDED.title, client = EXCLUDED.client, prepared_by = EXCLUDED.prepared_by,
    start_date = EXCLUDED.start_date, end_date = EXCLUDED.end_date, version = EXCLUDED.version,
    classification = EXCLUDED.classification, id_prefix = EXCLUDED.id_prefix,
    executive_summary = EXCLUDED.executive_summary, methodology = EXCLUDED.methodology,
    scope_notes = EXCLUDED.scope_notes, include_fixed = EXCLUDED.include_fixed, updated_at = now()
RETURNING *;
