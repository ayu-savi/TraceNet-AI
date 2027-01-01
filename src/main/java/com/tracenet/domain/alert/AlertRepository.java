package com.tracenet.domain.alert;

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
public interface AlertRepository extends JpaRepository<Alert, UUID>, JpaSpecificationExecutor<Alert> {

    List<Alert> findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(UUID investigationId);

    Optional<Alert> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Optional<Alert> findByInvestigationIdAndRuleCodeAndPrimaryEntityId(
            UUID investigationId,
            String ruleCode,
            UUID primaryEntityId
    );

    long countByInvestigationId(UUID investigationId);

    long countByInvestigationIdAndStatus(UUID investigationId, AlertStatus status);

    long countByInvestigationIdAndSeverity(UUID investigationId, AlertSeverity severity);

    long countByInvestigationIdInAndSeverity(Collection<UUID> investigationIds, AlertSeverity severity);

    @Query("SELECT COUNT(a) FROM Alert a WHERE a.investigationId IN :ids AND a.severity = :severity AND a.status <> :excludedStatus")
    long countActiveByInvestigationIdInAndSeverity(
            @Param("ids") Collection<UUID> ids,
            @Param("severity") AlertSeverity severity,
            @Param("excludedStatus") AlertStatus excludedStatus
    );

    @Query("SELECT a FROM Alert a WHERE a.investigationId IN :ids AND a.status <> :excludedStatus "
            + "AND a.severity IN :severities ORDER BY a.riskScore DESC, a.createdAt DESC")
    List<Alert> findPriorityAlerts(
            @Param("ids") Collection<UUID> ids,
            @Param("severities") Collection<AlertSeverity> severities,
            @Param("excludedStatus") AlertStatus excludedStatus,
            Pageable pageable
    );

    List<Alert> findByInvestigationIdIn(Collection<UUID> investigationIds);
}
