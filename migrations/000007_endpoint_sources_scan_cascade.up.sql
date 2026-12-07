-- endpoint_sources.scan_id used ON DELETE SET NULL, but the unique constraint
-- endpoint_sources_unique is NULLS NOT DISTINCT and includes scan_id. Deleting
-- a project (which cascades to its scans) nulls every source row's scan_id; when
-- one endpoint was discovered by two or more scans, the second row collapses onto
-- the first and violates the constraint, so the whole delete fails. Scans are only
-- ever removed together with their project, so cascade the source rows instead of
-- nulling them.
ALTER TABLE endpoint_sources DROP CONSTRAINT endpoint_sources_scan_id_fkey;
ALTER TABLE endpoint_sources ADD CONSTRAINT endpoint_sources_scan_id_fkey
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE;
