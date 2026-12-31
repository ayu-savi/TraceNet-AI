package com.tracenet.api.ai.dto;

import java.time.Instant;
import java.util.UUID;

public record AiConversationResponse(
        UUID id,
        UUID investigationId,
        UUID userId,
        String title,
        Instant createdAt,
        Instant updatedAt
) {
}
