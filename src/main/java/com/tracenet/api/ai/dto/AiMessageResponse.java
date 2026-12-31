package com.tracenet.api.ai.dto;

import com.tracenet.domain.ai.AiMessageRole;

import java.time.Instant;
import java.util.UUID;

public record AiMessageResponse(
        UUID id,
        UUID conversationId,
        AiMessageRole role,
        String content,
        String citations,
        int unverifiedCitationsStripped,
        String modelIdentifier,
        Instant createdAt
) {
}
