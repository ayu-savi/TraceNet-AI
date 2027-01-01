package com.tracenet.domain.threatintel;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "enrichment_runs")
public class EnrichmentRun {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "triggered_by_id")
    private UUID triggeredById;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_source", nullable = false, length = 32)
    private EnrichmentTriggerSource triggerSource;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private EnrichmentStatus status;

    @Column(name = "indicators_extracted", nullable = false)
    private int indicatorsExtracted = 0;

    @Column(name = "indicators_eligible", nullable = false)
    private int indicatorsEligible = 0;

    @Column(name = "indicators_enriched", nullable = false)
    private int indicatorsEnriched = 0;

    @Column(name = "indicators_skipped_non_public", nullable = false)
    private int indicatorsSkippedNonPublic = 0;

    @Column(name = "indicators_cache_hits", nullable = false)
    private int indicatorsCacheHits = 0;

    @Column(name = "provider_failures", nullable = false)
    private int providerFailures = 0;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "summary", nullable = false)
    private String summary = "{}";

    @Column(name = "started_at", nullable = false)
    private Instant startedAt = Instant.now();

    @Column(name = "completed_at")
    private Instant completedAt;

    public EnrichmentRun() {}

    public EnrichmentRun(UUID investigationId, UUID triggeredById, EnrichmentTriggerSource triggerSource) {
        this.investigationId = investigationId;
        this.triggeredById = triggeredById;
        this.triggerSource = triggerSource;
        this.status = EnrichmentStatus.IN_PROGRESS;
        this.startedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getInvestigationId() { return investigationId; }
    public UUID getTriggeredById() { return triggeredById; }
    public EnrichmentTriggerSource getTriggerSource() { return triggerSource; }
    public EnrichmentStatus getStatus() { return status; }
    public void setStatus(EnrichmentStatus status) { this.status = status; }
    public int getIndicatorsExtracted() { return indicatorsExtracted; }
    public void setIndicatorsExtracted(int indicatorsExtracted) { this.indicatorsExtracted = indicatorsExtracted; }
    public int getIndicatorsEligible() { return indicatorsEligible; }
    public void setIndicatorsEligible(int indicatorsEligible) { this.indicatorsEligible = indicatorsEligible; }
    public int getIndicatorsEnriched() { return indicatorsEnriched; }
    public void setIndicatorsEnriched(int indicatorsEnriched) { this.indicatorsEnriched = indicatorsEnriched; }
    public int getIndicatorsSkippedNonPublic() { return indicatorsSkippedNonPublic; }
    public void setIndicatorsSkippedNonPublic(int indicatorsSkippedNonPublic) { this.indicatorsSkippedNonPublic = indicatorsSkippedNonPublic; }
    public int getIndicatorsCacheHits() { return indicatorsCacheHits; }
    public void setIndicatorsCacheHits(int indicatorsCacheHits) { this.indicatorsCacheHits = indicatorsCacheHits; }
    public int getProviderFailures() { return providerFailures; }
    public void setProviderFailures(int providerFailures) { this.providerFailures = providerFailures; }
    public String getSummary() { return summary; }
    public void setSummary(String summary) { this.summary = summary; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public void setCompletedAt(Instant completedAt) { this.completedAt = completedAt; }
}
