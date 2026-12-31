package com.tracenet.domain.evidence;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Repository
public interface UploadLeaseRepository extends JpaRepository<UploadLease, UUID> {

    @Query("""
        SELECT COUNT(l) > 0
        FROM UploadLease l
        WHERE l.stagingPath = :stagingPath
          AND l.leaseExpiresAt > :now
        """)
    boolean hasActiveLeaseForStagingPath(
            @Param("stagingPath") String stagingPath,
            @Param("now") Instant now
    );

    @Query("""
        SELECT COUNT(l) > 0
        FROM UploadLease l
        WHERE l.investigationId = :investigationId
          AND l.targetSha256 = :targetSha256
          AND l.leaseExpiresAt > :now
        """)
    boolean hasActiveLeaseForTarget(
            @Param("investigationId") UUID investigationId,
            @Param("targetSha256") String targetSha256,
            @Param("now") Instant now
    );

    @Modifying
    @Transactional
    @Query("""
        UPDATE UploadLease l
        SET l.leaseExpiresAt = :newExpiresAt,
            l.heartbeatAt = :heartbeatAt
        WHERE l.id = :leaseId
        """)
    int extendLease(
            @Param("leaseId") UUID leaseId,
            @Param("newExpiresAt") Instant newExpiresAt,
            @Param("heartbeatAt") Instant heartbeatAt
    );

    @Modifying
    @Transactional
    @Query("""
        UPDATE UploadLease l
        SET l.targetSha256 = :targetSha256,
            l.leaseExpiresAt = :newExpiresAt,
            l.heartbeatAt = :heartbeatAt
        WHERE l.id = :leaseId
        """)
    int bindTargetSha256(
            @Param("leaseId") UUID leaseId,
            @Param("targetSha256") String targetSha256,
            @Param("newExpiresAt") Instant newExpiresAt,
            @Param("heartbeatAt") Instant heartbeatAt
    );

    List<UploadLease> findByLeaseExpiresAtBefore(Instant cutoff);
}
