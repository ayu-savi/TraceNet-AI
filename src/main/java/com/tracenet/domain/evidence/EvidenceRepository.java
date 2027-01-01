package com.tracenet.domain.evidence;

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
public interface EvidenceRepository extends JpaRepository<Evidence, UUID>, JpaSpecificationExecutor<Evidence> {

    List<Evidence> findByInvestigationIdOrderByUploadedAtDesc(UUID investigationId);

    Page<Evidence> findByInvestigationIdOrderByUploadedAtDesc(UUID investigationId, Pageable pageable);

    Optional<Evidence> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Optional<Evidence> findByInvestigationIdAndSha256Hash(UUID investigationId, String sha256Hash);

    boolean existsByInvestigationIdAndSha256Hash(UUID investigationId, String sha256Hash);

    long countByInvestigationId(UUID investigationId);

    long countByInvestigationIdIn(Collection<UUID> investigationIds);

    @Query("SELECT e.status, COUNT(e) FROM Evidence e WHERE e.investigationId IN :ids GROUP BY e.status")
    List<Object[]> countGroupedByStatus(@Param("ids") Collection<UUID> ids);

    @Query("SELECT e.status, COUNT(e) FROM Evidence e WHERE e.investigationId = :id GROUP BY e.status")
    List<Object[]> countGroupedByStatusForInvestigation(@Param("id") UUID id);

    @Query("SELECT e.investigationId, e.status, COUNT(e) FROM Evidence e WHERE e.investigationId IN :ids GROUP BY e.investigationId, e.status")
    List<Object[]> countGroupedByInvestigationAndStatus(@Param("ids") Collection<UUID> ids);

    List<Evidence> findByStatusNot(EvidenceStatus status);
}
