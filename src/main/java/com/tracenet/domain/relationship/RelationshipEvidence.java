package com.tracenet.domain.relationship;

import jakarta.persistence.*;

import java.util.UUID;

@Entity
@Table(
    name = "relationship_evidence",
    uniqueConstraints = {
        @UniqueConstraint(name = "idx_rel_ev_unique", columnNames = {"relationship_id", "event_id"})
    }
)
public class RelationshipEvidence {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "relationship_id", nullable = false)
    private UUID relationshipId;

    @Column(name = "event_id", nullable = false)
    private UUID eventId;

    @Column(name = "evidence_id", nullable = false)
    private UUID evidenceId;

    public RelationshipEvidence() {}

    public RelationshipEvidence(UUID relationshipId, UUID eventId, UUID evidenceId) {
        this.relationshipId = relationshipId;
        this.eventId = eventId;
        this.evidenceId = evidenceId;
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getRelationshipId() { return relationshipId; }
    public void setRelationshipId(UUID relationshipId) { this.relationshipId = relationshipId; }

    public UUID getEventId() { return eventId; }
    public void setEventId(UUID eventId) { this.eventId = eventId; }

    public UUID getEvidenceId() { return evidenceId; }
    public void setEvidenceId(UUID evidenceId) { this.evidenceId = evidenceId; }
}
