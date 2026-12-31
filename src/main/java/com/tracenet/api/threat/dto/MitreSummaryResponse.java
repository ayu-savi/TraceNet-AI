package com.tracenet.api.threat.dto;

import com.tracenet.domain.alert.AlertSeverity;

import java.util.List;
import java.util.UUID;

public record MitreSummaryResponse(
        UUID investigationId,
        int activeTechniqueCount,
        List<MitreTacticGroup> tactics
) {
    public record MitreTacticGroup(
            String tactic,
            long alertCount,
            List<MitreTechniqueHit> techniques
    ) {}

    public record MitreTechniqueHit(
            String techniqueId,
            String techniqueName,
            long alertCount,
            AlertSeverity maxSeverity,
            int maxRiskScore
    ) {}
}
