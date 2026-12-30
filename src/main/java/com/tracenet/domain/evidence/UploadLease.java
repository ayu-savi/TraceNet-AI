package com.tracenet.domain.evidence;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "upload_leases",
    uniqueConstraints = {
        @UniqueConstraint(name = "idx_upload_leases_staging", columnNames = {"staging_path"})
    }
)
public class UploadLease {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "staging_path", nullable = false, unique = true, length = 512)
    private String stagingPath;

    @Column(name = "target_sha256", length = 64, columnDefinition = "CHAR(64)")
    private String targetSha256;

    @Column(name = "lease_expires_at", nullable = false)
    private Instant leaseExpiresAt;

    @Column(name = "heartbeat_at", nullable = false)
    private Instant heartbeatAt = Instant.now();

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public UploadLease() {}

    public UploadLease(UUID investigationId, String stagingPath, Instant leaseExpiresAt) {
        this.investigationId = investigationId;
        this.stagingPath = stagingPath;
        this.leaseExpiresAt = leaseExpiresAt;
        this.heartbeatAt = Instant.now();
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public String getStagingPath() { return stagingPath; }
    public void setStagingPath(String stagingPath) { this.stagingPath = stagingPath; }

    public String getTargetSha256() { return targetSha256; }
    public void setTargetSha256(String targetSha256) { this.targetSha256 = targetSha256; }

    public Instant getLeaseExpiresAt() { return leaseExpiresAt; }
    public void setLeaseExpiresAt(Instant leaseExpiresAt) { this.leaseExpiresAt = leaseExpiresAt; }

    public Instant getHeartbeatAt() { return heartbeatAt; }
    public void setHeartbeatAt(Instant heartbeatAt) { this.heartbeatAt = heartbeatAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
