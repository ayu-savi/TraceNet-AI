package com.tracenet.domain.audit;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, UUID>, JpaSpecificationExecutor<AuditLog> {
    List<AuditLog> findByUserIdOrderByCreatedAtDesc(UUID userId);
    List<AuditLog> findByInvestigationIdOrderByCreatedAtDesc(UUID investigationId);
    List<AuditLog> findTop8ByInvestigationIdOrderByCreatedAtDesc(UUID investigationId);
    List<AuditLog> findTop10ByInvestigationIdInOrderByCreatedAtDesc(Collection<UUID> investigationIds);
    List<AuditLog> findTop20ByInvestigationIdAndResourceIdOrderByCreatedAtDesc(UUID investigationId, String resourceId);
}
