package com.tracenet.api.entity;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.entity.dto.AnalysisSummaryResponse;
import com.tracenet.api.entity.dto.EntityResponse;
import com.tracenet.api.entity.dto.ObservationGroupResponse;
import com.tracenet.api.entity.dto.RelationshipResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.service.analysis.AnalysisService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}")
public class EntityController {

    private final AnalysisService analysisService;

    public EntityController(AnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping("/analysis/run")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AnalysisSummaryResponse>> runAnalysis(
            @PathVariable UUID investigationId,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        AnalysisSummaryResponse summary = analysisService.runAnalysisPass(
                investigationId,
                principal.getId(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(summary));
    }

    @GetMapping("/entities")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<EntityResponse>>> listEntities(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) EntityType entityType,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        PagedResponse<EntityResponse> response = analysisService.listEntities(
                investigationId, entityType, search, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/entities/{entityId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<EntityResponse>> getEntity(
            @PathVariable UUID investigationId,
            @PathVariable UUID entityId
    ) {
        EntityResponse response = analysisService.getEntity(investigationId, entityId);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/relationships")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<RelationshipResponse>>> listRelationships(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) RelationshipType relationshipType,
            @RequestParam(required = false) String ruleCode,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        PagedResponse<RelationshipResponse> response = analysisService.listRelationships(
                investigationId, relationshipType, ruleCode, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/observation-groups")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<ObservationGroupResponse>>> listObservationGroups(
            @PathVariable UUID investigationId
    ) {
        List<ObservationGroupResponse> response = analysisService.listObservationGroups(investigationId);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
