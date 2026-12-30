package com.tracenet.domain.relationship;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "relationships",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "idx_rel_inv_src_tgt_type",
            columnNames = {"investigation_id", "source_entity_id", "target_entity_id", "relationship_type"}
        )
    }
)
public class EntityRelationship {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "source_entity_id", nullable = false)
    private UUID sourceEntityId;

    @Column(name = "target_entity_id", nullable = false)
    private UUID targetEntityId;

    @Enumerated(EnumType.STRING)
    @Column(name = "relationship_type", nullable = false, length = 100)
    private RelationshipType relationshipType;

    @Column(name = "rule_code", length = 50)
    private String ruleCode;

    @Column(name = "confidence_score", nullable = false, precision = 3, scale = 2)
    private BigDecimal confidenceScore = BigDecimal.ONE;

    @Column(nullable = false)
    private int weight = 1;

    @Column(name = "supporting_event_count", nullable = false)
    private int supportingEventCount = 1;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String explanation;

    @Column(name = "first_seen_utc")
    private Instant firstSeenUtc;

    @Column(name = "last_seen_utc")
    private Instant lastSeenUtc;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "metadata", nullable = false)
    private String metadata = "{}";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public EntityRelationship() {}

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public UUID getSourceEntityId() { return sourceEntityId; }
    public void setSourceEntityId(UUID sourceEntityId) { this.sourceEntityId = sourceEntityId; }

    public UUID getTargetEntityId() { return targetEntityId; }
    public void setTargetEntityId(UUID targetEntityId) { this.targetEntityId = targetEntityId; }

    public RelationshipType getRelationshipType() { return relationshipType; }
    public void setRelationshipType(RelationshipType relationshipType) { this.relationshipType = relationshipType; }

    public String getRuleCode() { return ruleCode; }
    public void setRuleCode(String ruleCode) { this.ruleCode = ruleCode; }

    public BigDecimal getConfidenceScore() { return confidenceScore; }
    public void setConfidenceScore(BigDecimal confidenceScore) { this.confidenceScore = confidenceScore; }

    public int getWeight() { return weight; }
    public void setWeight(int weight) { this.weight = weight; }

    public int getSupportingEventCount() { return supportingEventCount; }
    public void setSupportingEventCount(int supportingEventCount) { this.supportingEventCount = supportingEventCount; }

    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }

    public Instant getFirstSeenUtc() { return firstSeenUtc; }
    public void setFirstSeenUtc(Instant firstSeenUtc) { this.firstSeenUtc = firstSeenUtc; }

    public Instant getLastSeenUtc() { return lastSeenUtc; }
    public void setLastSeenUtc(Instant lastSeenUtc) { this.lastSeenUtc = lastSeenUtc; }

    public String getMetadata() { return metadata; }
    public void setMetadata(String metadata) { this.metadata = metadata; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }
}
