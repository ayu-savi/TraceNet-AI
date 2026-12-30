package com.tracenet.api.entity.dto;

import com.tracenet.domain.relationship.RelationshipType;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record RelationshipResponse(
        UUID id,
        UUID investigationId,
        UUID sourceEntityId,
        String sourceEntityLabel,
        UUID targetEntityId,
        String targetEntityLabel,
        RelationshipType relationshipType,
        String ruleCode,
        BigDecimal confidenceScore,
        int weight,
        int supportingEventCount,
        String explanation,
        Instant firstSeenUtc,
        Instant lastSeenUtc
) {
}
