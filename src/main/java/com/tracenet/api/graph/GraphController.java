package com.tracenet.api.graph;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.graph.dto.GraphResponse;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.service.graph.GraphBuilderService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.math.BigDecimal;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/graph")
public class GraphController {

    private final GraphBuilderService graphBuilderService;

    public GraphController(GraphBuilderService graphBuilderService) {
        this.graphBuilderService = graphBuilderService;
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<GraphResponse>> getGraph(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) Set<EntityType> entityTypes,
            @RequestParam(required = false) Set<RelationshipType> relationshipTypes,
            @RequestParam(required = false) BigDecimal minConfidence,
            @RequestParam(required = false) Set<String> ruleCodes,
            @RequestParam(required = false) Integer minWeight
    ) {
        GraphResponse graph = graphBuilderService.buildGraph(
                investigationId, entityTypes, relationshipTypes, minConfidence, ruleCodes, minWeight
        );
        return ResponseEntity.ok(ApiResponse.ok(graph));
    }

    @GetMapping("/nodes/{entityId}/expand")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<GraphResponse>> expandNode(
            @PathVariable UUID investigationId,
            @PathVariable UUID entityId
    ) {
        GraphResponse subgraph = graphBuilderService.expandNode(investigationId, entityId);
        return ResponseEntity.ok(ApiResponse.ok(subgraph));
    }

    @GetMapping("/edges/{relationshipId}/evidence")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<ForensicEventResponse>>> getEdgeEvidence(
            @PathVariable UUID investigationId,
            @PathVariable UUID relationshipId
    ) {
        List<ForensicEventResponse> evidence = graphBuilderService.getEdgeEvidence(investigationId, relationshipId);
        return ResponseEntity.ok(ApiResponse.ok(evidence));
    }
}
