package com.tracenet.api.evidence.dto;

import com.tracenet.api.audit.dto.AuditLogResponse;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record EvidenceProvenanceResponse(
        UUID evidenceId,
        UUID investigationId,
        String fileName,
        long fileSizeBytes,
        EvidenceFileType fileType,
        String mimeType,
        String sha256Hash,
        String storagePath,
        String sourceAttribution,
        String description,
        EvidenceStatus status,
        UUID uploadedById,
        String uploadedByUsername,
        Instant uploadedAt,
        long extractedEventCount,
        ProcessingJobResponse latestJob,
        List<AuditLogResponse> recentAuditEntries
) {}
