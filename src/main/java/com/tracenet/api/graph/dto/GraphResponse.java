package com.tracenet.api.graph.dto;

import java.util.List;
import java.util.Map;

public record GraphResponse(
        List<GraphNodeDto> nodes,
        List<GraphEdgeDto> edges,
        int totalNodes,
        int totalEdges,
        boolean pruned,
        Map<String, Object> appliedFilters
) {
}
