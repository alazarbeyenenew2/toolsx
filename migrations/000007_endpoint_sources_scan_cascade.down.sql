ALTER TABLE endpoint_sources DROP CONSTRAINT endpoint_sources_scan_id_fkey;
ALTER TABLE endpoint_sources ADD CONSTRAINT endpoint_sources_scan_id_fkey
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL;
