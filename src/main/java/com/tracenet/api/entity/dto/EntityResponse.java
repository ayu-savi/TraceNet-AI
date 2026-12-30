package com.tracenet.api.entity.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.tracenet.domain.entity.EntityType;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record EntityResponse(
        UUID id,
        UUID investigationId,
        EntityType entityType,
        String normalizedValue,
        String displayName,
        int riskScore,
        BigDecimal confidenceScore,
        Instant firstSeenUtc,
        Instant lastSeenUtc,
        int occurrenceCount,
        String metadata,
        List<RelationshipResponse> relationships
) {
}
