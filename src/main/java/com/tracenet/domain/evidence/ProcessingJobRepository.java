package com.tracenet.domain.evidence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ProcessingJobRepository extends JpaRepository<ProcessingJob, UUID> {

    Optional<ProcessingJob> findTopByEvidenceIdOrderByCreatedAtDesc(UUID evidenceId);

    List<ProcessingJob> findByEvidenceIdOrderByCreatedAtDesc(UUID evidenceId);

    List<ProcessingJob> findByEvidenceIdInOrderByCreatedAtDesc(Collection<UUID> evidenceIds);

    List<ProcessingJob> findByInvestigationIdOrderByCreatedAtDesc(UUID investigationId);

    List<ProcessingJob> findByStatus(JobStatus status);

    long countByStatus(JobStatus status);

    @Query("""
        SELECT j FROM ProcessingJob j
        WHERE j.status = :status
          AND j.lastHeartbeatAt < :staleBefore
        """)
    List<ProcessingJob> findStaleJobs(
            @Param("status") JobStatus status,
            @Param("staleBefore") Instant staleBefore
    );
}
