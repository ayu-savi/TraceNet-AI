package com.tracenet.service.parser;

import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventRecordLocatorType;
import com.tracenet.domain.event.EventSeverity;

import java.time.Instant;

public record ParsedEventRecord(
        EventRecordLocatorType locatorType,
        long locatorValue,
        String parserName,
        String parserVersion,
        String eventFingerprint,
        Instant timestampUtc,
        String timestampOriginal,
        boolean timestampInferred,
        String eventType,
        EventCategory category,
        EventSeverity severity,
        String sourceIp,
        String destinationIp,
        String username,
        String hostname,
        String domain,
        String action,
        EventOutcome outcome,
        String rawPayload,
        String parsedAttributesJson
) {
}
