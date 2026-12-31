package com.tracenet.api.threat.dto;

import com.tracenet.domain.alert.AlertSeverity;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

public record ThreatAssessmentSummaryResponse(
        UUID investigationId,
        int riskScore,
        AlertSeverity overallSeverity,
        long totalAlerts,
        long openAlerts,
        long acknowledgedAlerts,
        long dismissedAlerts,
        long resolvedAlerts,
        int alertsGeneratedOrUpdated,
        int entitiesScored,
        int causalPivotBonusCount,
        Map<String, Long> severityBreakdown,
        Instant assessedAt
) {
}
