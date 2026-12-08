-- Helpers for HTTP history full-text search. Bodies are stored as BYTEA and
-- may not be valid UTF-8 (binary responses); wsw_bytea_text falls back to an
-- escaped form instead of failing the whole query. Headers are rendered as
-- "Name: value" lines so searches match what the UI shows.
CREATE OR REPLACE FUNCTION wsw_bytea_text(b bytea) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
BEGIN
    IF b IS NULL OR length(b) = 0 THEN
        RETURN '';
    END IF;
    RETURN convert_from(b, 'UTF8');
EXCEPTION WHEN others THEN
    RETURN encode(b, 'escape');
END;
$$;

CREATE OR REPLACE FUNCTION wsw_headers_text(h jsonb) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT coalesce(string_agg(e.key || ': ' || v.value, E'\n'), '')
    FROM jsonb_each(coalesce(h, '{}'::jsonb)) AS e(key, vals)
    CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(e.vals) = 'array' THEN e.vals ELSE jsonb_build_array(e.vals) END) AS v(value)
$$;
