package com.tracenet.api.intelligence.dto;

import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse.ActivityFeedItem;
import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse.EntityDiscoveryItem;
import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse.PriorityAlertItem;
import com.tracenet.api.report.dto.ReportResponse;
import com.tracenet.domain.alert.AlertSeverity;

import java.util.List;
import java.util.Map;
import java.util.UUID;

public record InvestigationOverviewResponse(
        UUID investigationId,
        int riskScore,
        AlertSeverity overallSeverity,
        int pivotBonusCount,
        boolean hasThreatAssessment,
        long totalAlertsCount,
        long openAlertsCount,
        long criticalAlertsCount,
        long highAlertsCount,
        long evidenceCount,
        long failedEvidenceCount,
        long processingEvidenceCount,
        Map<String, Long> evidenceStatusBreakdown,
        long eventsCount,
        long entitiesCount,
        long relationshipsCount,
        long reportsCount,
        List<PriorityAlertItem> topAlerts,
        List<EntityDiscoveryItem> topEntities,
        List<ActivityFeedItem> recentActivity,
        List<ReportResponse> recentReports
) {}
