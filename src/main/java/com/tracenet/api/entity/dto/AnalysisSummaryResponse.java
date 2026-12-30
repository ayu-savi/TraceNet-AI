package com.tracenet.api.entity.dto;

import java.time.Instant;
import java.util.UUID;

public record AnalysisSummaryResponse(
        UUID investigationId,
        int eventsAnalyzed,
        int entitiesUpserted,
        int eventEntityLinksCreated,
        int observationGroupsCreated,
        int relationshipsCorrelated,
        Instant completedAt
) {
}
