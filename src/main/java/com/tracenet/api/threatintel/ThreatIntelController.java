package com.tracenet.api.threatintel;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.threatintel.dto.ThreatIntelDtos.*;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.threatintel.*;
import com.tracenet.service.threatintel.IocExtractionService;
import com.tracenet.service.threatintel.ThreatIntelEnrichmentService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@RestController
public class ThreatIntelController {

    private static final Set<String> ALLOWED_SORT_FIELDS = Set.of(
            "occurrenceCount", "evidenceCount", "normalizedValue", "indicatorType",
            "aggregateVerdict", "enrichmentStatus", "lastSeenUtc", "lastEnrichedAt"
    );

    private final ThreatIntelEnrichmentService enrichmentService;

    public ThreatIntelController(ThreatIntelEnrichmentService enrichmentService) {
        this.enrichmentService = enrichmentService;
    }

    @GetMapping("/api/v1/intelligence/providers/status")
    public ResponseEntity<ApiResponse<List<ProviderStatusDto>>> getProviderStatuses() {
        return ResponseEntity.ok(ApiResponse.ok(enrichmentService.getProviderStatuses()));
    }

    @GetMapping("/api/v1/investigations/{investigationId}/intelligence/summary")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<ThreatIntelSummaryDto>> getSummary(
            @PathVariable UUID investigationId,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        return ResponseEntity.ok(ApiResponse.ok(enrichmentService.getSummary(investigationId, principal)));
    }

    @GetMapping("/api/v1/investigations/{investigationId}/intelligence/indicators")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<Page<IndicatorSummaryDto>>> listIndicators(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) IndicatorType indicatorType,
            @RequestParam(required = false) IntelVerdict verdict,
            @RequestParam(required = false) EnrichmentStatus status,
            @RequestParam(required = false) String provider,
            @RequestParam(required = false) String freshness,
            @RequestParam(required = false) Boolean publicOnly,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            @RequestParam(defaultValue = "occurrenceCount") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir
    ) {
        int safeSize = Math.min(Math.max(size, 1), 100);
        int safePage = Math.max(page, 0);
        String safeSort = ALLOWED_SORT_FIELDS.contains(sortBy) ? sortBy : "occurrenceCount";
        Sort.Direction direction = "asc".equalsIgnoreCase(sortDir) ? Sort.Direction.ASC : Sort.Direction.DESC;
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(direction, safeSort));

        return ResponseEntity.ok(ApiResponse.ok(enrichmentService.listIndicators(
                investigationId,
                indicatorType,
                verdict,
                status,
                provider,
                freshness,
                publicOnly,
                search,
                pageable
        )));
    }

    @GetMapping("/api/v1/investigations/{investigationId}/intelligence/indicators/{indicatorId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<IndicatorDetailDto>> getIndicatorDetail(
            @PathVariable UUID investigationId,
            @PathVariable UUID indicatorId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(enrichmentService.getIndicatorDetail(investigationId, indicatorId)));
    }

    @PostMapping("/api/v1/investigations/{investigationId}/intelligence/extract")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<Map<String, Integer>>> extractIndicators(
            @PathVariable UUID investigationId,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        UUID actorId = principal != null ? principal.getId() : null;
        IocExtractionService.ExtractedIocSummary summary = enrichmentService.extractOnly(investigationId, actorId);
        return ResponseEntity.ok(ApiResponse.ok(Map.of(
                "totalIndicators", summary.totalIndicators(),
                "newlyCreated", summary.newlyCreated(),
                "updated", summary.updated(),
                "nonPublicSkipped", summary.nonPublicSkipped()
        )));
    }

    @PostMapping("/api/v1/investigations/{investigationId}/intelligence/enrich")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<EnrichmentRunResponse>> enrichIndicators(
            @PathVariable UUID investigationId,
            @RequestBody(required = false) EnrichIndicatorsRequest request,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        UUID actorId = principal != null ? principal.getId() : null;
        EnrichmentTriggerSource trigger = (request != null && Boolean.TRUE.equals(request.refreshStale()))
                ? EnrichmentTriggerSource.REFRESH_STALE
                : EnrichmentTriggerSource.MANUAL;
        EnrichmentRunResponse run = enrichmentService.enrichInvestigation(investigationId, actorId, request, trigger);
        return ResponseEntity.ok(ApiResponse.ok(run));
    }
}
