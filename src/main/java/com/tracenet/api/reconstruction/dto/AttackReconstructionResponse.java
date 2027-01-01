package com.tracenet.api.reconstruction.dto;

import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.relationship.RelationshipType;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AttackReconstructionResponse(
        UUID investigationId,
        String activeMitreFilter,
        int totalNodes,
        boolean graphPruned,
        long totalEvents,
        boolean eventsTruncated,
        List<ReconstructionNodeDto> nodes,
        List<ReconstructionEdgeDto> edges,
        List<ReconstructionEventDto> events,
        List<AttackPathDto> attackPaths,
        List<MitreCoverageItem> mitreCoverage,
        List<ReconstructionAlertDto> alerts,
        List<EvidenceSourceDto> evidenceSources
) {
    public record ReconstructionNodeDto(
            UUID id,
            EntityType entityType,
            String normalizedValue,
            String displayName,
            int riskScore,
            int occurrenceCount,
            int degree
    ) {}

    public record ReconstructionEdgeDto(
            UUID id,
            UUID source,
            UUID target,
            RelationshipType relationshipType,
            String ruleCode,
            String evidenceOrigin,
            BigDecimal confidenceScore,
            int weight,
            int supportingEventCount,
            boolean hasMissingEvidence,
            String explanation,
            Instant firstSeenUtc,
            Instant lastSeenUtc,
            String mitreTactic,
            String mitreTechniqueId,
            String mitreTechniqueName,
            List<UUID> supportingEventIds,
            List<UUID> evidenceIds
    ) {}

    public record ReconstructionEventDto(
            UUID id,
            UUID evidenceId,
            String evidenceFileName,
            String evidenceSha256,
            Instant timestampUtc,
            long rawRecordNumber,
            String eventFingerprint,
            String eventType,
            EventCategory category,
            EventSeverity severity,
            EventOutcome outcome,
            String sourceIp,
            String destinationIp,
            String username,
            String hostname,
            String domain,
            String action,
            String parserName,
            String rawPayload,
            List<UUID> linkedEntityIds,
            List<UUID> linkedEdgeIds,
            List<String> linkedMitreTechniques
    ) {}

    public record AttackPathStepDto(
            int stepOrder,
            UUID edgeId,
            UUID sourceEntityId,
            String sourceLabel,
            UUID targetEntityId,
            String targetLabel,
            RelationshipType relationshipType,
            String ruleCode,
            String evidenceOrigin,
            BigDecimal confidenceScore,
            boolean hasMissingEvidence,
            String explanation,
            String whyIncluded,
            Instant firstSeenUtc,
            Instant lastSeenUtc,
            int supportingEventCount,
            List<UUID> supportingEventIds,
            String mitreTechniqueId
    ) {}

    public record AttackPathDto(
            String id,
            String title,
            BigDecimal overallConfidence,
            String completeness,
            boolean chronologicallyOrdered,
            boolean hasInferredSteps,
            boolean hasMissingEvidence,
            String uncertaintyNote,
            List<String> mitreTechniques,
            List<UUID> nodeIds,
            List<UUID> edgeIds,
            List<UUID> supportingEventIds,
            List<AttackPathStepDto> steps
    ) {}

    public record MitreCoverageItem(
            String tactic,
            String techniqueId,
            String techniqueName,
            String associationType,
            int edgeCount,
            int eventCount,
            int alertCount,
            List<UUID> entityIds,
            List<UUID> edgeIds,
            List<UUID> eventIds,
            List<UUID> alertIds,
            AlertSeverity maxSeverity
    ) {}

    public record ReconstructionAlertDto(
            UUID id,
            String title,
            String ruleCode,
            AlertSeverity severity,
            AlertStatus status,
            int riskScore,
            String mitreTechniqueId,
            UUID primaryEntityId,
            List<UUID> supportingEventIds,
            List<UUID> relatedEntityIds,
            List<UUID> relatedEdgeIds
    ) {}

    public record EvidenceSourceDto(
            UUID id,
            String fileName,
            EvidenceFileType fileType,
            String sha256Hash,
            String sourceAttribution,
            EvidenceStatus status
    ) {}
}
