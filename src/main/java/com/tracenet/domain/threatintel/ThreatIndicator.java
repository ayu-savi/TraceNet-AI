package com.tracenet.domain.threatintel;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "indicators",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "uq_indicators_inv_type_val",
            columnNames = {"investigation_id", "indicator_type", "normalized_value"}
        )
    }
)
public class ThreatIndicator {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "entity_id")
    private UUID entityId;

    @Enumerated(EnumType.STRING)
    @Column(name = "indicator_type", nullable = false, length = 32)
    private IndicatorType indicatorType;

    @Column(name = "normalized_value", nullable = false, length = 512)
    private String normalizedValue;

    @Column(name = "raw_value", nullable = false, length = 512)
    private String rawValue;

    @Column(name = "is_public_routable", nullable = false)
    private boolean publicRoutable = true;

    @Enumerated(EnumType.STRING)
    @Column(name = "ip_scope", nullable = false, length = 32)
    private IpScope ipScope = IpScope.NOT_APPLICABLE;

    @Enumerated(EnumType.STRING)
    @Column(name = "origin_classification", nullable = false, length = 32)
    private IntelligenceOrigin originClassification = IntelligenceOrigin.OBSERVED;

    @Enumerated(EnumType.STRING)
    @Column(name = "enrichment_status", nullable = false, length = 32)
    private EnrichmentStatus enrichmentStatus = EnrichmentStatus.PENDING;

    @Enumerated(EnumType.STRING)
    @Column(name = "aggregate_verdict", nullable = false, length = 32)
    private IntelVerdict aggregateVerdict = IntelVerdict.UNKNOWN;

    @Column(name = "aggregate_confidence", precision = 4, scale = 2)
    private BigDecimal aggregateConfidence;

    @Column(name = "has_provider_conflict", nullable = false)
    private boolean hasProviderConflict = false;

    @Column(name = "occurrence_count", nullable = false)
    private int occurrenceCount = 1;

    @Column(name = "evidence_count", nullable = false)
    private int evidenceCount = 0;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "source_evidence_ids", nullable = false)
    private String sourceEvidenceIds = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "sample_locations", nullable = false)
    private String sampleLocations = "[]";

    @Column(name = "first_seen_utc")
    private Instant firstSeenUtc;

    @Column(name = "last_seen_utc")
    private Instant lastSeenUtc;

    @Column(name = "last_enriched_at")
    private Instant lastEnrichedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public ThreatIndicator() {}

    public ThreatIndicator(
            UUID investigationId,
            IndicatorType indicatorType,
            String normalizedValue,
            String rawValue,
            boolean publicRoutable,
            IpScope ipScope
    ) {
        this.investigationId = investigationId;
        this.indicatorType = indicatorType;
        this.normalizedValue = normalizedValue;
        this.rawValue = rawValue;
        this.publicRoutable = publicRoutable;
        this.ipScope = ipScope;
        this.originClassification = IntelligenceOrigin.OBSERVED;
        this.enrichmentStatus = publicRoutable ? EnrichmentStatus.PENDING : EnrichmentStatus.SKIPPED_NON_PUBLIC;
        this.aggregateVerdict = IntelVerdict.UNKNOWN;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }
    public UUID getEntityId() { return entityId; }
    public void setEntityId(UUID entityId) { this.entityId = entityId; }
    public IndicatorType getIndicatorType() { return indicatorType; }
    public void setIndicatorType(IndicatorType indicatorType) { this.indicatorType = indicatorType; }
    public String getNormalizedValue() { return normalizedValue; }
    public void setNormalizedValue(String normalizedValue) { this.normalizedValue = normalizedValue; }
    public String getRawValue() { return rawValue; }
    public void setRawValue(String rawValue) { this.rawValue = rawValue; }
    public boolean isPublicRoutable() { return publicRoutable; }
    public void setPublicRoutable(boolean publicRoutable) { this.publicRoutable = publicRoutable; }
    public IpScope getIpScope() { return ipScope; }
    public void setIpScope(IpScope ipScope) { this.ipScope = ipScope; }
    public IntelligenceOrigin getOriginClassification() { return originClassification; }
    public void setOriginClassification(IntelligenceOrigin originClassification) { this.originClassification = originClassification; }
    public EnrichmentStatus getEnrichmentStatus() { return enrichmentStatus; }
    public void setEnrichmentStatus(EnrichmentStatus enrichmentStatus) { this.enrichmentStatus = enrichmentStatus; }
    public IntelVerdict getAggregateVerdict() { return aggregateVerdict; }
    public void setAggregateVerdict(IntelVerdict aggregateVerdict) { this.aggregateVerdict = aggregateVerdict; }
    public BigDecimal getAggregateConfidence() { return aggregateConfidence; }
    public void setAggregateConfidence(BigDecimal aggregateConfidence) { this.aggregateConfidence = aggregateConfidence; }
    public boolean isHasProviderConflict() { return hasProviderConflict; }
    public void setHasProviderConflict(boolean hasProviderConflict) { this.hasProviderConflict = hasProviderConflict; }
    public int getOccurrenceCount() { return occurrenceCount; }
    public void setOccurrenceCount(int occurrenceCount) { this.occurrenceCount = occurrenceCount; }
    public int getEvidenceCount() { return evidenceCount; }
    public void setEvidenceCount(int evidenceCount) { this.evidenceCount = evidenceCount; }
    public String getSourceEvidenceIds() { return sourceEvidenceIds; }
    public void setSourceEvidenceIds(String sourceEvidenceIds) { this.sourceEvidenceIds = sourceEvidenceIds; }
    public String getSampleLocations() { return sampleLocations; }
    public void setSampleLocations(String sampleLocations) { this.sampleLocations = sampleLocations; }
    public Instant getFirstSeenUtc() { return firstSeenUtc; }
    public void setFirstSeenUtc(Instant firstSeenUtc) { this.firstSeenUtc = firstSeenUtc; }
    public Instant getLastSeenUtc() { return lastSeenUtc; }
    public void setLastSeenUtc(Instant lastSeenUtc) { this.lastSeenUtc = lastSeenUtc; }
    public Instant getLastEnrichedAt() { return lastEnrichedAt; }
    public void setLastEnrichedAt(Instant lastEnrichedAt) { this.lastEnrichedAt = lastEnrichedAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
