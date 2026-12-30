-- V3: Evidence Vault, Upload Leases, Persistent Processing Jobs, and Canonical Events Schema

CREATE TABLE IF NOT EXISTS evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_size_bytes BIGINT NOT NULL,
    file_type VARCHAR(50) NOT NULL,
    mime_type VARCHAR(100) NOT NULL,
    sha256_hash CHAR(64) NOT NULL,
    storage_path VARCHAR(512) NOT NULL,
    source_attribution VARCHAR(255) NULL,
    description TEXT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'UPLOADED',
    error_message TEXT NULL,
    uploaded_by_id UUID NOT NULL,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_evidence_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_evidence_uploaded_by
        FOREIGN KEY (uploaded_by_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_evidence_investigation ON evidence(investigation_id);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_inv_hash ON evidence(investigation_id, sha256_hash);

CREATE TABLE IF NOT EXISTS upload_leases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    staging_path VARCHAR(512) NOT NULL,
    target_sha256 CHAR(64) NULL,
    lease_expires_at TIMESTAMPTZ NOT NULL,
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_upload_leases_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_leases_staging ON upload_leases(staging_path);
CREATE INDEX IF NOT EXISTS idx_upload_leases_expires ON upload_leases(lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_upload_leases_inv ON upload_leases(investigation_id);
CREATE INDEX IF NOT EXISTS idx_upload_leases_target ON upload_leases(investigation_id, target_sha256);

CREATE TABLE IF NOT EXISTS processing_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_id UUID NOT NULL,
    investigation_id UUID NOT NULL,
    stage VARCHAR(30) NOT NULL DEFAULT 'PENDING',
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    progress_percent INTEGER NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100),
    records_processed INTEGER NOT NULL DEFAULT 0,
    records_failed INTEGER NOT NULL DEFAULT 0,
    locked_by VARCHAR(100) NULL,
    locked_at TIMESTAMPTZ NULL,
    last_heartbeat_at TIMESTAMPTZ NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    retry_after TIMESTAMPTZ NULL,
    error_message TEXT NULL,
    started_at TIMESTAMPTZ NULL,
    completed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_processing_jobs_evidence
        FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE,
    CONSTRAINT fk_processing_jobs_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_jobs_evidence ON processing_jobs(evidence_id);
CREATE INDEX IF NOT EXISTS idx_jobs_investigation ON processing_jobs(investigation_id);
CREATE INDEX IF NOT EXISTS idx_jobs_claimable
    ON processing_jobs(status, last_heartbeat_at)
    WHERE status IN ('PENDING', 'RUNNING');

CREATE TABLE IF NOT EXISTS events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    raw_record_locator_type VARCHAR(30) NOT NULL DEFAULT 'LINE_NUMBER',
    raw_record_locator_value BIGINT NOT NULL,
    raw_record_number BIGINT NOT NULL,
    parser_name VARCHAR(100) NOT NULL,
    parser_version VARCHAR(30) NOT NULL,
    event_fingerprint CHAR(64) NOT NULL,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    timestamp_original VARCHAR(100) NULL,
    timestamp_inferred BOOLEAN NOT NULL DEFAULT FALSE,
    event_type VARCHAR(100) NOT NULL,
    category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'INFORMATIONAL',
    source_ip VARCHAR(45) NULL,
    destination_ip VARCHAR(45) NULL,
    username VARCHAR(100) NULL,
    hostname VARCHAR(255) NULL,
    domain VARCHAR(255) NULL,
    action VARCHAR(50) NULL,
    outcome VARCHAR(30) NOT NULL DEFAULT 'UNKNOWN',
    raw_payload TEXT NOT NULL,
    parsed_attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_events_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_events_evidence
        FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_events_unique_source_parser
    ON events(investigation_id, evidence_id, raw_record_locator_type, raw_record_locator_value, parser_name, parser_version);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_fingerprint ON events(event_fingerprint);
CREATE INDEX IF NOT EXISTS idx_events_investigation ON events(investigation_id);
CREATE INDEX IF NOT EXISTS idx_events_evidence ON events(evidence_id);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(investigation_id, timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_dest_ip ON events(destination_ip);
CREATE INDEX IF NOT EXISTS idx_events_username ON events(username);
CREATE INDEX IF NOT EXISTS idx_events_attributes_gin ON events USING GIN (parsed_attributes);
