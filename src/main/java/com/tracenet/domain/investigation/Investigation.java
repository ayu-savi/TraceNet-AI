package com.tracenet.domain.investigation;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "investigations")
public class Investigation {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "reference_code", nullable = false, unique = true, length = 32)
    private String referenceCode;

    @Column(nullable = false, length = 255)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private InvestigationStatus status = InvestigationStatus.OPEN;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private InvestigationPriority priority = InvestigationPriority.MEDIUM;

    @Column(name = "lead_investigator_id", nullable = false)
    private UUID leadInvestigatorId;

    @Column(name = "incident_date")
    private Instant incidentDate;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public Investigation() {}

    public Investigation(
            String referenceCode,
            String title,
            String description,
            InvestigationStatus status,
            InvestigationPriority priority,
            UUID leadInvestigatorId,
            Instant incidentDate
    ) {
        this.referenceCode = referenceCode;
        this.title = title;
        this.description = description;
        this.status = status != null ? status : InvestigationStatus.OPEN;
        this.priority = priority != null ? priority : InvestigationPriority.MEDIUM;
        this.leadInvestigatorId = leadInvestigatorId;
        this.incidentDate = incidentDate;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public String getReferenceCode() { return referenceCode; }
    public void setReferenceCode(String referenceCode) { this.referenceCode = referenceCode; }

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }

    public InvestigationStatus getStatus() { return status; }
    public void setStatus(InvestigationStatus status) { this.status = status; }

    public InvestigationPriority getPriority() { return priority; }
    public void setPriority(InvestigationPriority priority) { this.priority = priority; }

    public UUID getLeadInvestigatorId() { return leadInvestigatorId; }
    public void setLeadInvestigatorId(UUID leadInvestigatorId) { this.leadInvestigatorId = leadInvestigatorId; }

    public Instant getIncidentDate() { return incidentDate; }
    public void setIncidentDate(Instant incidentDate) { this.incidentDate = incidentDate; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    @PreUpdate
    public void preUpdate() {
        this.updatedAt = Instant.now();
    }
}
