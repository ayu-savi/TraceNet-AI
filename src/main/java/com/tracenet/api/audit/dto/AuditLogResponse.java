package com.tracenet.api.audit.dto;

import java.time.Instant;
import java.util.UUID;

public record AuditLogResponse(
        UUID id,
        UUID userId,
        String username,
        UUID investigationId,
        String action,
        String resourceType,
        String resourceId,
        String ipAddress,
        String userAgent,
        String details,
        Instant createdAt
) {}
