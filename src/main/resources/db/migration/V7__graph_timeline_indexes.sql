-- V7: Composite indexes for Graph Intelligence and Timeline Explorer queries

CREATE INDEX IF NOT EXISTS idx_events_inv_ts_rec
    ON events(investigation_id, timestamp_utc, raw_record_number);

CREATE INDEX IF NOT EXISTS idx_events_inv_cat_ts
    ON events(investigation_id, category, timestamp_utc);

CREATE INDEX IF NOT EXISTS idx_events_inv_sev_ts
    ON events(investigation_id, severity, timestamp_utc);

CREATE INDEX IF NOT EXISTS idx_rel_inv_weight
    ON relationships(investigation_id, weight DESC);

CREATE INDEX IF NOT EXISTS idx_rel_inv_rule
    ON relationships(investigation_id, rule_code);

CREATE INDEX IF NOT EXISTS idx_rel_inv_src_tgt
    ON relationships(investigation_id, source_entity_id, target_entity_id);
