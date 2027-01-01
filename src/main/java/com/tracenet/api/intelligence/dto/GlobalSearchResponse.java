package com.tracenet.api.intelligence.dto;

import java.util.List;
import java.util.UUID;

public record GlobalSearchResponse(
        String query,
        int totalResults,
        List<SearchHit> investigations,
        List<SearchHit> evidence,
        List<SearchHit> entities,
        List<SearchHit> alerts
) {
    public record SearchHit(
            String category,
            UUID id,
            UUID investigationId,
            String investigationRef,
            String investigationTitle,
            String targetTab,
            String title,
            String subtitle,
            String badge
    ) {}
}
