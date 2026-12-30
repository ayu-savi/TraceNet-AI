package com.tracenet.api.graph.dto;

import com.tracenet.domain.relationship.RelationshipType;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record GraphEdgeDto(
        UUID id,
        UUID source,
        UUID target,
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
