package com.tracenet.domain.report;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ForensicReportRepository extends JpaRepository<ForensicReport, UUID> {

    List<ForensicReport> findByInvestigationIdOrderByGeneratedAtDesc(UUID investigationId);

    List<ForensicReport> findTop4ByInvestigationIdOrderByGeneratedAtDesc(UUID investigationId);

    Optional<ForensicReport> findByIdAndInvestigationId(UUID id, UUID investigationId);

    long countByInvestigationId(UUID investigationId);

    long countByInvestigationIdIn(Collection<UUID> investigationIds);

    @Query("SELECT r.investigationId, COUNT(r) FROM ForensicReport r WHERE r.investigationId IN :ids GROUP BY r.investigationId")
    List<Object[]> countGroupedByInvestigation(@Param("ids") Collection<UUID> ids);
}
