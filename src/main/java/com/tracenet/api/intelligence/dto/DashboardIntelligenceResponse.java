package com.tracenet.api.intelligence.dto;

import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationStatus;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public record DashboardIntelligenceResponse(
        long totalInvestigations,
        long openInvestigations,
        long activeInvestigations,
        long pendingReviewInvestigations,
        long closedInvestigations,
        long investigationsNeedingAttention,
        long totalEvidenceIngested,
        long failedEvidenceCount,
        long processingEvidenceCount,
        long totalEventsProcessed,
        long totalEntities,
        long totalRelationships,
        long totalReports,
        long criticalAlertsCount,
        long highAlertsCount,
        Map<String, Long> evidenceStatusBreakdown,
        List<CaseIntelligenceCard> caseSummaries,
        List<PriorityAlertItem> priorityAlerts,
        List<EntityDiscoveryItem> topEntities,
        List<ActivityFeedItem> recentActivity
) {
    public record CaseIntelligenceCard(
            UUID id,
            String referenceCode,
            String title,
            InvestigationStatus status,
            InvestigationPriority priority,
            String leadInvestigatorName,
            int memberCount,
            long evidenceCount,
            long failedEvidenceCount,
            long processingEvidenceCount,
            long eventCount,
            long entityCount,
            long openAlertsCount,
            long criticalAlertsCount,
            long reportCount,
            int riskScore,
            AlertSeverity overallSeverity,
            boolean hasThreatAssessment,
            boolean needsAttention,
            Instant updatedAt
    ) {}

    public record PriorityAlertItem(
            UUID id,
            UUID investigationId,
            String investigationRef,
            String title,
            String ruleCode,
            AlertSeverity severity,
            AlertStatus status,
            int riskScore,
            String mitreTechniqueId,
            Instant createdAt
    ) {}

    public record EntityDiscoveryItem(
            UUID id,
            UUID investigationId,
            String investigationRef,
            EntityType entityType,
            String normalizedValue,
            String displayName,
            int riskScore,
            int occurrenceCount
    ) {}

    public record ActivityFeedItem(
            UUID id,
            UUID investigationId,
            String investigationRef,
            String action,
            String resourceType,
            String resourceId,
            String actorName,
            Instant createdAt
    ) {}
}
