package com.tracenet.api.evidence.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceStatus;

import java.time.Instant;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record EvidenceResponse(
        UUID id,
        UUID investigationId,
        String fileName,
        long fileSizeBytes,
        EvidenceFileType fileType,
        String sha256Hash,
        String sourceAttribution,
        String description,
        EvidenceStatus status,
        String errorMessage,
        UUID uploadedById,
        Instant uploadedAt,
        ProcessingJobResponse latestJob
) {
}
