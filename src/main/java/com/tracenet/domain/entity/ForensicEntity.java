package com.tracenet.domain.entity;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "entities",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "idx_entities_inv_type_val",
            columnNames = {"investigation_id", "entity_type", "normalized_value"}
        )
    }
)
public class ForensicEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Enumerated(EnumType.STRING)
    @Column(name = "entity_type", nullable = false, length = 50)
    private EntityType entityType;

    @Column(name = "normalized_value", nullable = false, length = 512)
    private String normalizedValue;

    @Column(name = "display_name", nullable = false, length = 255)
    private String displayName;

    @Column(name = "risk_score", nullable = false)
    private int riskScore = 0;

    @Column(name = "confidence_score", nullable = false, precision = 3, scale = 2)
    private BigDecimal confidenceScore = BigDecimal.ONE;

    @Column(name = "first_seen_utc")
    private Instant firstSeenUtc;

    @Column(name = "last_seen_utc")
    private Instant lastSeenUtc;

    @Column(name = "occurrence_count", nullable = false)
    private int occurrenceCount = 1;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "metadata", nullable = false)
    private String metadata = "{}";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public ForensicEntity() {}

    public ForensicEntity(
            UUID investigationId,
            EntityType entityType,
            String normalizedValue,
            String displayName,
            Instant seenAt
    ) {
        this.investigationId = investigationId;
        this.entityType = entityType;
        this.normalizedValue = normalizedValue;
        this.displayName = displayName;
        this.firstSeenUtc = seenAt;
        this.lastSeenUtc = seenAt;
        this.occurrenceCount = 1;
        this.riskScore = 0;
        this.confidenceScore = BigDecimal.ONE;
        this.metadata = "{}";
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public EntityType getEntityType() { return entityType; }
    public void setEntityType(EntityType entityType) { this.entityType = entityType; }

    public String getNormalizedValue() { return normalizedValue; }
    public void setNormalizedValue(String normalizedValue) { this.normalizedValue = normalizedValue; }

    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }

    public int getRiskScore() { return riskScore; }
    public void setRiskScore(int riskScore) { this.riskScore = riskScore; }

    public BigDecimal getConfidenceScore() { return confidenceScore; }
    public void setConfidenceScore(BigDecimal confidenceScore) { this.confidenceScore = confidenceScore; }

    public Instant getFirstSeenUtc() { return firstSeenUtc; }
    public void setFirstSeenUtc(Instant firstSeenUtc) { this.firstSeenUtc = firstSeenUtc; }

    public Instant getLastSeenUtc() { return lastSeenUtc; }
    public void setLastSeenUtc(Instant lastSeenUtc) { this.lastSeenUtc = lastSeenUtc; }

    public int getOccurrenceCount() { return occurrenceCount; }
    public void setOccurrenceCount(int occurrenceCount) { this.occurrenceCount = occurrenceCount; }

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
