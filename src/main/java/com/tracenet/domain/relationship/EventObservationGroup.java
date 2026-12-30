package com.tracenet.domain.relationship;

import jakarta.persistence.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "event_observation_groups",
    uniqueConstraints = {
        @UniqueConstraint(name = "idx_eog_unique", columnNames = {"group_id", "observation_event_id"})
    }
)
public class EventObservationGroup {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "group_id", nullable = false)
    private UUID groupId;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "canonical_event_id", nullable = false)
    private UUID canonicalEventId;

    @Column(name = "observation_event_id", nullable = false)
    private UUID observationEventId;

    @Column(name = "match_confidence", nullable = false, precision = 3, scale = 2)
    private BigDecimal matchConfidence = BigDecimal.ONE;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public EventObservationGroup() {}

    public EventObservationGroup(
            UUID groupId,
            UUID investigationId,
            UUID canonicalEventId,
            UUID observationEventId,
            BigDecimal matchConfidence
    ) {
        this.groupId = groupId;
        this.investigationId = investigationId;
        this.canonicalEventId = canonicalEventId;
        this.observationEventId = observationEventId;
        this.matchConfidence = matchConfidence != null ? matchConfidence : BigDecimal.ONE;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getGroupId() { return groupId; }
    public void setGroupId(UUID groupId) { this.groupId = groupId; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public UUID getCanonicalEventId() { return canonicalEventId; }
    public void setCanonicalEventId(UUID canonicalEventId) { this.canonicalEventId = canonicalEventId; }

    public UUID getObservationEventId() { return observationEventId; }
    public void setObservationEventId(UUID observationEventId) { this.observationEventId = observationEventId; }

    public BigDecimal getMatchConfidence() { return matchConfidence; }
    public void setMatchConfidence(BigDecimal matchConfidence) { this.matchConfidence = matchConfidence; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
