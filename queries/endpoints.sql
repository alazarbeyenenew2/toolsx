-- name: UpsertEndpoint :one
-- Insert an endpoint or merge new information into the existing row. The
-- classification is replaced only when the new signal is at least as
-- confident as the stored one. xmax = 0 tells the caller whether the row
-- was newly inserted.
INSERT INTO endpoints (
    id, project_id, method, method_inferred, normalized_url, scheme, host, path,
    query, has_query, has_body, classification, classification_confidence, first_source
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
)
ON CONFLICT (project_id, method, normalized_url) DO UPDATE SET
    method_inferred = endpoints.method_inferred AND EXCLUDED.method_inferred,
    has_body = endpoints.has_body OR EXCLUDED.has_body,
    classification = CASE
        WHEN EXCLUDED.classification_confidence >= endpoints.classification_confidence
        THEN EXCLUDED.classification ELSE endpoints.classification END,
    classification_confidence = GREATEST(endpoints.classification_confidence, EXCLUDED.classification_confidence),
    updated_at = now()
RETURNING *, (xmax = 0)::boolean AS inserted;

-- name: ApplyObservationSummary :one
UPDATE endpoints SET
    last_status_code = $2,
    last_content_type = $3,
    last_request_size = $4,
    last_response_size = $5,
    last_response_time_ms = $6,
    last_redirect_url = $7,
    last_error = $8,
    auth_status = $9,
    -- A real response is authoritative; a failed request only replaces the
    -- classification when it is at least as confident as the stored one.
    classification = CASE WHEN sqlc.arg(authoritative)::boolean OR sqlc.arg(classification)::text <> '' AND sqlc.arg(confidence)::real >= classification_confidence
        THEN sqlc.arg(classification)::text ELSE classification END,
    classification_confidence = CASE WHEN sqlc.arg(authoritative)::boolean OR sqlc.arg(confidence)::real >= classification_confidence
        THEN sqlc.arg(confidence)::real ELSE classification_confidence END,
    observation_count = observation_count + 1,
    last_observed_at = now(),
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: SetClassificationOverride :one
UPDATE endpoints SET classification_override = $2, updated_at = now()
WHERE id = $1
RETURNING *;

-- name: GetEndpoint :one
SELECT * FROM endpoints WHERE id = $1;

-- name: InsertEndpointSource :exec
INSERT INTO endpoint_sources (id, endpoint_id, scan_id, source_type, source_url, detail)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (endpoint_id, scan_id, source_type, source_url) DO NOTHING;

-- name: ListEndpointSources :many
SELECT * FROM endpoint_sources WHERE endpoint_id = $1 ORDER BY discovered_at;

-- name: InsertObservation :one
INSERT INTO endpoint_observations (
    id, endpoint_id, scan_id, method, url, status_code, content_type,
    request_size, response_size, response_time_ms, redirect_url, error,
    request_headers, response_headers, response_body, body_truncated, auth_context
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17
)
RETURNING *;

-- name: ListObservations :many
SELECT * FROM endpoint_observations
WHERE endpoint_id = $1
ORDER BY observed_at DESC
LIMIT $2;

-- name: UpsertParameter :exec
INSERT INTO endpoint_parameters (id, endpoint_id, parameter_name, parameter_location, parameter_type, required)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (endpoint_id, parameter_name, parameter_location) DO UPDATE SET
    parameter_type = CASE WHEN EXCLUDED.parameter_type <> '' THEN EXCLUDED.parameter_type ELSE endpoint_parameters.parameter_type END,
    required = endpoint_parameters.required OR EXCLUDED.required;

-- name: ListParameters :many
SELECT * FROM endpoint_parameters WHERE endpoint_id = $1 ORDER BY parameter_location, parameter_name;

-- name: UpsertForm :one
INSERT INTO forms (id, endpoint_id, page_url, method, action_url, content_type)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (endpoint_id, page_url) DO UPDATE SET content_type = EXCLUDED.content_type
RETURNING *, (xmax = 0)::boolean AS inserted;

-- name: InsertFormField :exec
INSERT INTO form_fields (id, form_id, name, field_type, required, options)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListForms :many
SELECT * FROM forms WHERE endpoint_id = $1 ORDER BY created_at;

-- name: ListFormFields :many
SELECT * FROM form_fields WHERE form_id = ANY($1::uuid[]) ORDER BY name;

-- name: EndpointFacets :one
SELECT
    count(*)::bigint AS total,
    count(*) FILTER (WHERE COALESCE(classification_override, classification) = 'api')::bigint AS api,
    count(*) FILTER (WHERE COALESCE(classification_override, classification) = 'webpage')::bigint AS webpage,
    count(*) FILTER (WHERE COALESCE(classification_override, classification) IN ('static','javascript','css','image','document'))::bigint AS static,
    count(*) FILTER (WHERE last_status_code BETWEEN 200 AND 299)::bigint AS s2xx,
    count(*) FILTER (WHERE last_status_code BETWEEN 300 AND 399)::bigint AS s3xx,
    count(*) FILTER (WHERE last_status_code BETWEEN 400 AND 499)::bigint AS s4xx,
    count(*) FILTER (WHERE last_status_code >= 500)::bigint AS s5xx
FROM endpoints WHERE project_id = $1;

-- name: ListEndpointHosts :many
SELECT DISTINCT host FROM endpoints WHERE project_id = $1 ORDER BY host;
