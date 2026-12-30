-- V4: Canonical Entities, Event-Entity Links, Deterministic Relationships, Evidence Links, and Observation Groups

CREATE TABLE IF NOT EXISTS entities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    entity_type VARCHAR(50) NOT NULL,
    normalized_value VARCHAR(512) NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    confidence_score DECIMAL(3,2) NOT NULL DEFAULT 1.00 CHECK (confidence_score BETWEEN 0.0 AND 1.0),
    first_seen_utc TIMESTAMPTZ NULL,
    last_seen_utc TIMESTAMPTZ NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_entities_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_inv_type_val
    ON entities(investigation_id, entity_type, normalized_value);
CREATE INDEX IF NOT EXISTS idx_entities_investigation ON entities(investigation_id);
CREATE INDEX IF NOT EXISTS idx_entities_risk ON entities(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_entities_metadata_gin ON entities USING GIN (metadata);

CREATE TABLE IF NOT EXISTS event_entities (
    event_id UUID NOT NULL,
    entity_id UUID NOT NULL,
    role_in_event VARCHAR(50) NOT NULL,
    CONSTRAINT pk_event_entities PRIMARY KEY (event_id, entity_id, role_in_event),
    CONSTRAINT fk_event_entities_event
        FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE,
    CONSTRAINT fk_event_entities_entity
        FOREIGN KEY (entity_id) REFERENCES entities(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ee_entity ON event_entities(entity_id);

CREATE TABLE IF NOT EXISTS relationships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id UUID NOT NULL,
    source_entity_id UUID NOT NULL,
    target_entity_id UUID NOT NULL,
    relationship_type VARCHAR(100) NOT NULL,
    rule_code VARCHAR(50) NULL,
    confidence_score DECIMAL(3,2) NOT NULL DEFAULT 1.00 CHECK (confidence_score BETWEEN 0.0 AND 1.0),
    weight INTEGER NOT NULL DEFAULT 1,
    supporting_event_count INTEGER NOT NULL DEFAULT 1,
    explanation TEXT NOT NULL,
    first_seen_utc TIMESTAMPTZ NULL,
    last_seen_utc TIMESTAMPTZ NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_relationships_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_relationships_source
        FOREIGN KEY (source_entity_id) REFERENCES entities(id) ON DELETE CASCADE,
    CONSTRAINT fk_relationships_target
        FOREIGN KEY (target_entity_id) REFERENCES entities(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rel_inv_src_tgt_type
    ON relationships(investigation_id, source_entity_id, target_entity_id, relationship_type);
CREATE INDEX IF NOT EXISTS idx_rel_investigation ON relationships(investigation_id);
CREATE INDEX IF NOT EXISTS idx_rel_source ON relationships(source_entity_id);
CREATE INDEX IF NOT EXISTS idx_rel_target ON relationships(target_entity_id);

CREATE TABLE IF NOT EXISTS relationship_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    relationship_id UUID NOT NULL,
    event_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    CONSTRAINT fk_rel_evidence_relationship
        FOREIGN KEY (relationship_id) REFERENCES relationships(id) ON DELETE CASCADE,
    CONSTRAINT fk_rel_evidence_event
        FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE,
    CONSTRAINT fk_rel_evidence_evidence
        FOREIGN KEY (evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_rel_ev_unique ON relationship_evidence(relationship_id, event_id);
CREATE INDEX IF NOT EXISTS idx_rel_ev_rel ON relationship_evidence(relationship_id);
CREATE INDEX IF NOT EXISTS idx_rel_ev_event ON relationship_evidence(event_id);

CREATE TABLE IF NOT EXISTS event_observation_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL,
    investigation_id UUID NOT NULL,
    canonical_event_id UUID NOT NULL,
    observation_event_id UUID NOT NULL,
    match_confidence DECIMAL(3,2) NOT NULL DEFAULT 1.00 CHECK (match_confidence BETWEEN 0.0 AND 1.0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_eog_investigation
        FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE,
    CONSTRAINT fk_eog_canonical_event
        FOREIGN KEY (canonical_event_id) REFERENCES events(id) ON DELETE CASCADE,
    CONSTRAINT fk_eog_observation_event
        FOREIGN KEY (observation_event_id) REFERENCES events(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_eog_unique
    ON event_observation_groups(group_id, observation_event_id);
CREATE INDEX IF NOT EXISTS idx_eog_inv ON event_observation_groups(investigation_id);
CREATE INDEX IF NOT EXISTS idx_eog_canonical ON event_observation_groups(canonical_event_id);
