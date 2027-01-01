package com.tracenet.api.entity.dto;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record ObservationGroupResponse(
        UUID id,
        UUID groupId,
        UUID canonicalEventId,
        UUID canonicalEvidenceId,
        String canonicalEventType,
        String canonicalSourceIp,
        String canonicalDestinationIp,
        String canonicalHostname,
        Instant canonicalTimestampUtc,
        UUID observationEventId,
        UUID observationEvidenceId,
        Instant observationTimestampUtc,
        BigDecimal matchConfidence,
        Instant createdAt
) {}
