package com.tracenet.domain.ai;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "ai_hypotheses")
public class AiHypothesis {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "source_message_id")
    private UUID sourceMessageId;

    @Column(name = "title", nullable = false, length = 255)
    private String title;

    @Column(name = "statement", nullable = false, columnDefinition = "TEXT")
    private String statement;

    @Column(name = "rationale", nullable = false, columnDefinition = "TEXT")
    private String rationale;

    @Enumerated(EnumType.STRING)
    @Column(name = "epistemic_classification", nullable = false, length = 32)
    private EpistemicClassification epistemicClassification = EpistemicClassification.UNVERIFIED_HYPOTHESIS;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 32)
    private HypothesisStatus status = HypothesisStatus.UNVERIFIED;

    @Column(name = "confidence_note", length = 512)
    private String confidenceNote;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "supporting_references", nullable = false)
    private String supportingReferences = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "contradicting_references", nullable = false)
    private String contradictingReferences = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "missing_evidence", nullable = false)
    private String missingEvidence = "[]";

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "recommended_checks", nullable = false)
    private String recommendedChecks = "[]";

    @Column(name = "analyst_notes", columnDefinition = "TEXT")
    private String analystNotes;

    @Column(name = "reviewed_by_id")
    private UUID reviewedById;

    @Column(name = "reviewed_at")
    private Instant reviewedAt;

    @Column(name = "created_by_model", length = 100)
    private String createdByModel;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public AiHypothesis() {}

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }
    public UUID getSourceMessageId() { return sourceMessageId; }
    public void setSourceMessageId(UUID sourceMessageId) { this.sourceMessageId = sourceMessageId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getStatement() { return statement; }
    public void setStatement(String statement) { this.statement = statement; }
    public String getRationale() { return rationale; }
    public void setRationale(String rationale) { this.rationale = rationale; }
    public EpistemicClassification getEpistemicClassification() { return epistemicClassification; }
    public void setEpistemicClassification(EpistemicClassification epistemicClassification) { this.epistemicClassification = epistemicClassification; }
    public HypothesisStatus getStatus() { return status; }
    public void setStatus(HypothesisStatus status) { this.status = status; }
    public String getConfidenceNote() { return confidenceNote; }
    public void setConfidenceNote(String confidenceNote) { this.confidenceNote = confidenceNote; }
    public String getSupportingReferences() { return supportingReferences; }
    public void setSupportingReferences(String supportingReferences) { this.supportingReferences = supportingReferences; }
    public String getContradictingReferences() { return contradictingReferences; }
    public void setContradictingReferences(String contradictingReferences) { this.contradictingReferences = contradictingReferences; }
    public String getMissingEvidence() { return missingEvidence; }
    public void setMissingEvidence(String missingEvidence) { this.missingEvidence = missingEvidence; }
    public String getRecommendedChecks() { return recommendedChecks; }
    public void setRecommendedChecks(String recommendedChecks) { this.recommendedChecks = recommendedChecks; }
    public String getAnalystNotes() { return analystNotes; }
    public void setAnalystNotes(String analystNotes) { this.analystNotes = analystNotes; }
    public UUID getReviewedById() { return reviewedById; }
    public void setReviewedById(UUID reviewedById) { this.reviewedById = reviewedById; }
    public Instant getReviewedAt() { return reviewedAt; }
    public void setReviewedAt(Instant reviewedAt) { this.reviewedAt = reviewedAt; }
    public String getCreatedByModel() { return createdByModel; }
    public void setCreatedByModel(String createdByModel) { this.createdByModel = createdByModel; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
