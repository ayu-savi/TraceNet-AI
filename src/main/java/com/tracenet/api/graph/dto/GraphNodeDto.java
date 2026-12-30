package com.tracenet.api.graph.dto;

import com.tracenet.domain.entity.EntityType;

import java.util.UUID;

public record GraphNodeDto(
        UUID id,
        EntityType entityType,
        String normalizedValue,
        String displayName,
        int riskScore,
        int occurrenceCount,
        int degree,
        boolean isCentral,
        String metadata
) {
}
