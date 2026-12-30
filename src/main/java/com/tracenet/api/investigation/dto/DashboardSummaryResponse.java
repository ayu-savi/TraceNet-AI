package com.tracenet.api.investigation.dto;

import java.util.List;

public record DashboardSummaryResponse(
        long totalInvestigations,
        long openInvestigations,
        long activeInvestigations,
        long pendingReviewInvestigations,
        long closedInvestigations,
        long totalEvidenceIngested,
        long criticalAlertsCount,
        long totalEventsProcessed,
        List<InvestigationResponse> recentInvestigations
) {
}
