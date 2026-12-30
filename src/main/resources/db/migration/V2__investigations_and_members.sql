-- V2: Investigations and Investigation Members Schema for TraceNet AI

CREATE TABLE IF NOT EXISTS investigations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference_code VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'OPEN',
    priority VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    lead_investigator_id UUID NOT NULL,
    incident_date TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_investigations_lead_investigator
        FOREIGN KEY (lead_investigator_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_investigations_reference ON investigations(reference_code);
CREATE INDEX IF NOT EXISTS idx_investigations_status ON investigations(status);
CREATE INDEX IF NOT EXISTS idx_investigations_lead ON investigations(lead_investigator_id);
CREATE INDEX IF NOT EXISTS idx_investigations_created_at ON investigations(created_at DESC);

CREATE TABLE IF NOT EXISTS investigation_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_in_case VARCHAR(30) NOT NULL DEFAULT 'INVESTIGATOR',
    added_by_id UUID NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_investigation_members_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_members_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_investigation_members_added_by
        FOREIGN KEY (added_by_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_inv_members_unique ON investigation_members(investigation_id, user_id);
CREATE INDEX IF NOT EXISTS idx_inv_members_user ON investigation_members(user_id);
CREATE INDEX IF NOT EXISTS idx_inv_members_investigation ON investigation_members(investigation_id);
