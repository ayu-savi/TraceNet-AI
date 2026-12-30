package com.tracenet.domain.relationship;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface EntityRelationshipRepository
        extends JpaRepository<EntityRelationship, UUID>, JpaSpecificationExecutor<EntityRelationship> {

    List<EntityRelationship> findByInvestigationIdOrderByWeightDesc(UUID investigationId);

    Optional<EntityRelationship> findByInvestigationIdAndSourceEntityIdAndTargetEntityIdAndRelationshipType(
            UUID investigationId,
            UUID sourceEntityId,
            UUID targetEntityId,
            RelationshipType relationshipType
    );

    List<EntityRelationship> findBySourceEntityIdOrTargetEntityId(UUID sourceEntityId, UUID targetEntityId);

    long countByInvestigationId(UUID investigationId);
}
