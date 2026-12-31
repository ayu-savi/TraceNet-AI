package com.tracenet.api.threat.dto;

import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record AlertResponse(
        UUID id,
        UUID investigationId,
        String title,
        String description,
        String ruleCode,
        AlertSeverity severity,
        AlertStatus status,
        int riskScore,
        BigDecimal confidenceScore,
        String mitreTactic,
        String mitreTechniqueId,
        String mitreTechniqueName,
        UUID primaryEntityId,
        String primaryEntityLabel,
        String supportingEventIds,
        String scoreBreakdown,
        UUID triagedById,
        Instant triagedAt,
        String triageNotes,
        Instant createdAt,
        Instant updatedAt
) {
}
