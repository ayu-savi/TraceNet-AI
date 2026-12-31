package com.tracenet.api.report.dto;

import com.tracenet.domain.report.ReportType;

import java.time.Instant;
import java.util.UUID;

public record ReportResponse(
        UUID id,
        UUID investigationId,
        String title,
        ReportType reportType,
        String sha256Hash,
        long fileSizeBytes,
        UUID generatedById,
        Instant generatedAt
) {
}
