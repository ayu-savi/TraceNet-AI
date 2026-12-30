package com.tracenet.api.event.dto;

import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;

import java.time.Instant;
import java.util.UUID;

public record ForensicEventResponse(
        UUID id,
        UUID evidenceId,
        Instant timestampUtc,
        String eventType,
        EventCategory category,
        EventSeverity severity,
        EventOutcome outcome,
        String sourceIp,
        String destinationIp,
        String username,
        String hostname,
        String domain,
        String action,
        String parserName,
        long rawRecordNumber,
        String eventFingerprint,
        String rawPayload,
        String parsedAttributes
) {
}
