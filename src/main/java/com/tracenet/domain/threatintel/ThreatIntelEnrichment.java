package com.tracenet.domain.threatintel;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "threat_intel_enrichments",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "uq_enrichments_indicator_provider",
            columnNames = {"indicator_id", "provider_name"}
        )
    }
)
public class ThreatIntelEnrichment {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "indicator_id", nullable = false)
    private UUID indicatorId;

    @Column(name = "provider_name", nullable = false, length = 48)
    private String providerName;

    @Column(name = "provider_reference_id", length = 255)
    private String providerReferenceId;

    @Enumerated(EnumType.STRING)
    @Column(name = "origin_classification", nullable = false, length = 32)
    private IntelligenceOrigin originClassification = IntelligenceOrigin.EXTERNAL_INTELLIGENCE;

    @Enumerated(EnumType.STRING)
    @Column(name = "response_status", nullable = false, length = 32)
    private ProviderResponseStatus responseStatus;

    @Enumerated(EnumType.STRING)
    @Column(name = "verdict", nullable = false, length = 32)
    private IntelVerdict verdict = IntelVerdict.UNKNOWN;

    @Column(name = "reputation_score")
    private Integer reputationScore;

    @Column(name = "confidence_score", precision = 4, scale = 2)
    private BigDecimal confidenceScore;

    @Column(name = "source_reliability", nullable = false, precision = 3, scale = 2)
    private BigDecimal sourceReliability;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "tags", nullable = false)
    private String tags = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "threat_categories", nullable = false)
    private String threatCategories = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "malware_families", nullable = false)
    private String malwareFamilies = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "mitre_techniques", nullable = false)
    private String mitreTechniques = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "raw_summary", nullable = false)
    private String rawSummary = "{}";

    @Column(name = "provider_first_seen_utc")
    private Instant providerFirstSeenUtc;

    @Column(name = "provider_last_seen_utc")
    private Instant providerLastSeenUtc;

    @Column(name = "retrieved_at", nullable = false)
    private Instant retrievedAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "error_message", length = 512)
    private String errorMessage;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public ThreatIntelEnrichment() {}

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }
    public UUID getIndicatorId() { return indicatorId; }
    public void setIndicatorId(UUID indicatorId) { this.indicatorId = indicatorId; }
    public String getProviderName() { return providerName; }
    public void setProviderName(String providerName) { this.providerName = providerName; }
    public String getProviderReferenceId() { return providerReferenceId; }
    public void setProviderReferenceId(String providerReferenceId) { this.providerReferenceId = providerReferenceId; }
    public IntelligenceOrigin getOriginClassification() { return originClassification; }
    public void setOriginClassification(IntelligenceOrigin originClassification) { this.originClassification = originClassification; }
    public ProviderResponseStatus getResponseStatus() { return responseStatus; }
    public void setResponseStatus(ProviderResponseStatus responseStatus) { this.responseStatus = responseStatus; }
    public IntelVerdict getVerdict() { return verdict; }
    public void setVerdict(IntelVerdict verdict) { this.verdict = verdict; }
    public Integer getReputationScore() { return reputationScore; }
    public void setReputationScore(Integer reputationScore) { this.reputationScore = reputationScore; }
    public BigDecimal getConfidenceScore() { return confidenceScore; }
    public void setConfidenceScore(BigDecimal confidenceScore) { this.confidenceScore = confidenceScore; }
    public BigDecimal getSourceReliability() { return sourceReliability; }
    public void setSourceReliability(BigDecimal sourceReliability) { this.sourceReliability = sourceReliability; }
    public String getTags() { return tags; }
    public void setTags(String tags) { this.tags = tags; }
    public String getThreatCategories() { return threatCategories; }
    public void setThreatCategories(String threatCategories) { this.threatCategories = threatCategories; }
    public String getMalwareFamilies() { return malwareFamilies; }
    public void setMalwareFamilies(String malwareFamilies) { this.malwareFamilies = malwareFamilies; }
    public String getMitreTechniques() { return mitreTechniques; }
    public void setMitreTechniques(String mitreTechniques) { this.mitreTechniques = mitreTechniques; }
    public String getRawSummary() { return rawSummary; }
    public void setRawSummary(String rawSummary) { this.rawSummary = rawSummary; }
    public Instant getProviderFirstSeenUtc() { return providerFirstSeenUtc; }
    public void setProviderFirstSeenUtc(Instant providerFirstSeenUtc) { this.providerFirstSeenUtc = providerFirstSeenUtc; }
    public Instant getProviderLastSeenUtc() { return providerLastSeenUtc; }
    public void setProviderLastSeenUtc(Instant providerLastSeenUtc) { this.providerLastSeenUtc = providerLastSeenUtc; }
    public Instant getRetrievedAt() { return retrievedAt; }
    public void setRetrievedAt(Instant retrievedAt) { this.retrievedAt = retrievedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public String getErrorMessage() { return errorMessage; }
    public void setErrorMessage(String errorMessage) { this.errorMessage = errorMessage; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
