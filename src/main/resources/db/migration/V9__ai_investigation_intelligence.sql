-- V9: AI Investigation Intelligence — Structured Responses, Context Freshness & Reviewable Hypotheses

ALTER TABLE ai_messages
    ADD COLUMN structured_response JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE ai_messages
    ADD COLUMN epistemic_classification VARCHAR(32);

ALTER TABLE ai_messages
    ADD COLUMN context_snapshot_at TIMESTAMPTZ;

ALTER TABLE ai_messages
    ADD COLUMN context_fingerprint VARCHAR(64);

CREATE TABLE IF NOT EXISTS ai_hypotheses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    source_message_id UUID,
    title VARCHAR(255) NOT NULL,
    statement TEXT NOT NULL,
    rationale TEXT NOT NULL,
    epistemic_classification VARCHAR(32) NOT NULL DEFAULT 'UNVERIFIED_HYPOTHESIS',
    status VARCHAR(32) NOT NULL DEFAULT 'UNVERIFIED',
    confidence_note VARCHAR(512),
    supporting_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradicting_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    analyst_notes TEXT,
    reviewed_by_id UUID,
    reviewed_at TIMESTAMPTZ,
    created_by_model VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_ai_hyp_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_ai_hyp_message
        FOREIGN KEY (source_message_id) REFERENCES ai_messages(id) ON DELETE SET NULL,
    CONSTRAINT fk_ai_hyp_reviewer
        FOREIGN KEY (reviewed_by_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_hyp_inv_status ON ai_hypotheses(investigation_id, status);
CREATE INDEX IF NOT EXISTS idx_ai_hyp_inv_created ON ai_hypotheses(investigation_id, created_at DESC);
