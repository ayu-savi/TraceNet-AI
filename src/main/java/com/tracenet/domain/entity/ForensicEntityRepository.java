package com.tracenet.domain.entity;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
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
public interface ForensicEntityRepository extends JpaRepository<ForensicEntity, UUID>, JpaSpecificationExecutor<ForensicEntity> {

    Optional<ForensicEntity> findByInvestigationIdAndEntityTypeAndNormalizedValue(
            UUID investigationId,
            EntityType entityType,
            String normalizedValue
    );

    Optional<ForensicEntity> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Page<ForensicEntity> findByInvestigationIdOrderByOccurrenceCountDesc(UUID investigationId, Pageable pageable);

    List<ForensicEntity> findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(UUID investigationId);

    long countByInvestigationId(UUID investigationId);

    long countByInvestigationIdIn(Collection<UUID> investigationIds);

    @Query("SELECT e.investigationId, COUNT(e) FROM ForensicEntity e WHERE e.investigationId IN :ids GROUP BY e.investigationId")
    List<Object[]> countGroupedByInvestigation(@Param("ids") Collection<UUID> ids);

    List<ForensicEntity> findTop8ByInvestigationIdInOrderByRiskScoreDescOccurrenceCountDesc(Collection<UUID> investigationIds);

    List<ForensicEntity> findTop6ByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(UUID investigationId);
}
