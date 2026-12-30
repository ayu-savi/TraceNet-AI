package com.tracenet.api.timeline.dto;

import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventSeverity;

import java.time.Instant;
import java.util.UUID;

public record TimelineMilestoneDto(
        UUID id,
        Instant timestampUtc,
        String title,
        String description,
        UUID eventId,
        EventSeverity severity,
        EventCategory category
) {
}
