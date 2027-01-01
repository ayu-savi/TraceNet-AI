package com.tracenet.domain.relationship;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Repository
public interface RelationshipEvidenceRepository extends JpaRepository<RelationshipEvidence, UUID> {

    List<RelationshipEvidence> findByRelationshipId(UUID relationshipId);

    List<RelationshipEvidence> findByRelationshipIdIn(Collection<UUID> relationshipIds);

    boolean existsByRelationshipIdAndEventId(UUID relationshipId, UUID eventId);
}
