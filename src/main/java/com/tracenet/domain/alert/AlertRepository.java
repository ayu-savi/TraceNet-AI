package com.tracenet.domain.alert;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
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
}
