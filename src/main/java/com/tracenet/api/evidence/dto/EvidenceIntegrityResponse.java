package com.tracenet.api.evidence.dto;

import java.time.Instant;
import java.util.UUID;

public record EvidenceIntegrityResponse(
        UUID evidenceId,
        UUID investigationId,
        String fileName,
        String status,
        boolean verified,
        String expectedSha256,
        String actualSha256,
        Long fileSizeBytes,
        boolean readOnly,
        String storagePath,
        String message,
        Instant verifiedAt
) {}
