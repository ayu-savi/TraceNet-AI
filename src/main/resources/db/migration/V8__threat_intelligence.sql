-- V8: External Threat Intelligence Indicators, Provider Enrichments & Enrichment Runs

CREATE TABLE indicators (
    id UUID PRIMARY KEY,
    investigation_id UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    entity_id UUID REFERENCES entities(id) ON DELETE SET NULL,
    indicator_type VARCHAR(32) NOT NULL,
    normalized_value VARCHAR(512) NOT NULL,
    raw_value VARCHAR(512) NOT NULL,
    is_public_routable BOOLEAN NOT NULL DEFAULT TRUE,
    ip_scope VARCHAR(32) NOT NULL DEFAULT 'NOT_APPLICABLE',
    origin_classification VARCHAR(32) NOT NULL DEFAULT 'OBSERVED',
    enrichment_status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    aggregate_verdict VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    aggregate_confidence NUMERIC(4,2),
    has_provider_conflict BOOLEAN NOT NULL DEFAULT FALSE,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    source_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    sample_locations JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_seen_utc TIMESTAMPTZ,
    last_seen_utc TIMESTAMPTZ,
    last_enriched_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_indicators_inv_type_val UNIQUE (investigation_id, indicator_type, normalized_value)
);

CREATE INDEX idx_indicators_inv_verdict ON indicators(investigation_id, aggregate_verdict);
CREATE INDEX idx_indicators_inv_status ON indicators(investigation_id, enrichment_status);
CREATE INDEX idx_indicators_inv_type ON indicators(investigation_id, indicator_type);
CREATE INDEX idx_indicators_type_val ON indicators(indicator_type, normalized_value);
CREATE INDEX idx_indicators_entity_id ON indicators(entity_id);

CREATE TABLE threat_intel_enrichments (
    id UUID PRIMARY KEY,
    investigation_id UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    indicator_id UUID NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    provider_name VARCHAR(48) NOT NULL,
    provider_reference_id VARCHAR(255),
    origin_classification VARCHAR(32) NOT NULL DEFAULT 'EXTERNAL_INTELLIGENCE',
    response_status VARCHAR(32) NOT NULL,
    verdict VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    reputation_score INTEGER,
    confidence_score NUMERIC(4,2),
    source_reliability NUMERIC(3,2) NOT NULL,
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    threat_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
    malware_families JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
    raw_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    provider_first_seen_utc TIMESTAMPTZ,
    provider_last_seen_utc TIMESTAMPTZ,
    retrieved_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    error_message VARCHAR(512),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_enrichments_indicator_provider UNIQUE (indicator_id, provider_name),
    CONSTRAINT chk_enrichments_reputation_range CHECK (reputation_score IS NULL OR (reputation_score >= 0 AND reputation_score <= 100)),
    CONSTRAINT chk_enrichments_confidence_range CHECK (confidence_score IS NULL OR (confidence_score >= 0 AND confidence_score <= 1))
);

CREATE INDEX idx_enrichments_inv_indicator ON threat_intel_enrichments(investigation_id, indicator_id);
CREATE INDEX idx_enrichments_provider_status ON threat_intel_enrichments(provider_name, response_status);
CREATE INDEX idx_enrichments_expires_at ON threat_intel_enrichments(expires_at);

CREATE TABLE enrichment_runs (
    id UUID PRIMARY KEY,
    investigation_id UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    triggered_by_id UUID REFERENCES users(id) ON DELETE SET NULL,
    trigger_source VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    indicators_extracted INTEGER NOT NULL DEFAULT 0,
    indicators_eligible INTEGER NOT NULL DEFAULT 0,
    indicators_enriched INTEGER NOT NULL DEFAULT 0,
    indicators_skipped_non_public INTEGER NOT NULL DEFAULT 0,
    indicators_cache_hits INTEGER NOT NULL DEFAULT 0,
    provider_failures INTEGER NOT NULL DEFAULT 0,
    summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ
);

CREATE INDEX idx_enrichment_runs_inv_started ON enrichment_runs(investigation_id, started_at DESC);
