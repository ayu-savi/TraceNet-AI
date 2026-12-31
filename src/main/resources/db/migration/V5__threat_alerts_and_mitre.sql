-- V5: Threat Alerts, Explainable Risk Score Breakdown, and MITRE ATT&CK Mapping

CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    rule_code VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM',
    status VARCHAR(30) NOT NULL DEFAULT 'OPEN',
    risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    confidence_score DECIMAL(3,2) NOT NULL DEFAULT 1.00 CHECK (confidence_score BETWEEN 0.0 AND 1.0),
    mitre_tactic VARCHAR(100) NULL,
    mitre_technique_id VARCHAR(20) NULL,
    mitre_technique_name VARCHAR(150) NULL,
    primary_entity_id UUID NULL,
    supporting_event_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    score_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    triaged_by_id UUID NULL,
    triaged_at TIMESTAMPTZ NULL,
    triage_notes TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_alerts_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_alerts_primary_entity
        FOREIGN KEY (primary_entity_id) REFERENCES entities(id) ON DELETE SET NULL,
    CONSTRAINT fk_alerts_triaged_by
        FOREIGN KEY (triaged_by_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_investigation_status ON alerts(investigation_id, status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_code ON alerts(rule_code);
CREATE INDEX IF NOT EXISTS idx_alerts_mitre ON alerts(mitre_technique_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_inv_rule_entity
    ON alerts(investigation_id, rule_code, primary_entity_id);
