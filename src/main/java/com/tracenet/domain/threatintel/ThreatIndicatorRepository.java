package com.tracenet.domain.threatintel;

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
public interface ThreatIndicatorRepository extends JpaRepository<ThreatIndicator, UUID>, JpaSpecificationExecutor<ThreatIndicator> {

    List<ThreatIndicator> findByInvestigationId(UUID investigationId);

    Optional<ThreatIndicator> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Optional<ThreatIndicator> findByInvestigationIdAndIndicatorTypeAndNormalizedValue(
            UUID investigationId,
            IndicatorType indicatorType,
            String normalizedValue
    );

    List<ThreatIndicator> findByInvestigationIdAndIdIn(UUID investigationId, Collection<UUID> ids);

    long countByInvestigationId(UUID investigationId);

    @Query("""
            SELECT COUNT(DISTINCT i.normalizedValue)
            FROM ThreatIndicator i
            WHERE i.investigationId = :invId
              AND i.publicRoutable = true
              AND EXISTS (
                SELECT 1 FROM ThreatIndicator other
                WHERE other.investigationId IN :accessibleIds
                  AND other.investigationId <> :invId
                  AND other.indicatorType = i.indicatorType
                  AND other.normalizedValue = i.normalizedValue
              )
            """)
    long countSharedAcrossAccessibleInvestigations(
            @Param("invId") UUID investigationId,
            @Param("accessibleIds") Collection<UUID> accessibleInvestigationIds
    );
}
