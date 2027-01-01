package com.tracenet.api.ai.dto;

import com.tracenet.domain.ai.AiMessageRole;
import com.tracenet.domain.ai.EpistemicClassification;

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
        Instant createdAt,
        String structuredResponse,
        EpistemicClassification epistemicClassification,
        Instant contextSnapshotAt,
        boolean contextStale
) {
    public AiMessageResponse(
            UUID id,
            UUID conversationId,
            AiMessageRole role,
            String content,
            String citations,
            int unverifiedCitationsStripped,
            String modelIdentifier,
            Instant createdAt
    ) {
        this(id, conversationId, role, content, citations, unverifiedCitationsStripped,
                modelIdentifier, createdAt, "{}", null, null, false);
    }
}
