package com.tracenet.domain.relationship;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface EntityRelationshipRepository
        extends JpaRepository<EntityRelationship, UUID>, JpaSpecificationExecutor<EntityRelationship> {

    List<EntityRelationship> findByInvestigationIdOrderByWeightDesc(UUID investigationId);

    Optional<EntityRelationship> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Optional<EntityRelationship> findByInvestigationIdAndSourceEntityIdAndTargetEntityIdAndRelationshipType(
            UUID investigationId,
            UUID sourceEntityId,
            UUID targetEntityId,
            RelationshipType relationshipType
    );

    @Query("SELECT r FROM EntityRelationship r WHERE r.investigationId = :investigationId "
            + "AND (r.sourceEntityId = :entityId OR r.targetEntityId = :entityId)")
    List<EntityRelationship> findByInvestigationIdAndEntityId(
            @Param("investigationId") UUID investigationId,
            @Param("entityId") UUID entityId
    );

    List<EntityRelationship> findBySourceEntityIdOrTargetEntityId(UUID sourceEntityId, UUID targetEntityId);

    long countByInvestigationId(UUID investigationId);

    long countByInvestigationIdIn(Collection<UUID> investigationIds);
}
