package com.tracenet.api.ai.dto;

import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.ai.HypothesisStatus;
import com.tracenet.domain.ai.QuestionIntent;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class AiIntelligenceDtos {

    private AiIntelligenceDtos() {}

    public record StructuredCitationDto(
            String type,
            String id,
            String label,
            EpistemicClassification originClassification,
            String evidenceFileName,
            String providerName,
            Instant timestampUtc,
            boolean directEvidence
    ) {}

    public record AiFindingDto(
            String findingId,
            String title,
            String explanation,
            EpistemicClassification epistemicClassification,
            List<StructuredCitationDto> supportingReferences,
            List<StructuredCitationDto> contradictingReferences,
            String confidenceExplanation,
            String timeRange,
            String recommendedAction
    ) {}

    public record AiRecommendationDto(
            String id,
            String title,
            String explanation,
            String whyItMatters,
            String priority,
            String expectedValue,
            String requiredAction,
            String targetModule,
            List<StructuredCitationDto> supportingReferences
    ) {}

    public record AiMitreReferenceDto(
            String techniqueId,
            String techniqueName,
            String tactic,
            String classification,
            String sourceAttribution,
            String missingEvidenceNote
    ) {}

    public record ContextFreshnessDto(
            Instant contextSnapshotAt,
            String contextFingerprint,
            boolean stale,
            int evidenceCount,
            int analyzedEvidenceCount,
            int failedEvidenceCount,
            int eventCount,
            int entityCount,
            int indicatorCount,
            int staleIndicatorCount,
            List<String> missingContextNotes
    ) {}

    public record StructuredAiResponseDto(
            QuestionIntent intent,
            EpistemicClassification dominantClassification,
            String mainAnswer,
            String conciseExplanation,
            List<AiFindingDto> keyFindings,
            List<StructuredCitationDto> evidenceReferences,
            List<StructuredCitationDto> externalIntelligenceReferences,
            List<String> analyticalInferences,
            List<String> unverifiedHypotheses,
            List<String> uncertaintiesAndLimitations,
            List<AiRecommendationDto> recommendedNextSteps,
            List<AiMitreReferenceDto> mitreReferences,
            String confidenceExplanation,
            ContextFreshnessDto dataFreshness,
            boolean structuredFallbackUsed
    ) {}

    public record AiHypothesisDto(
            UUID id,
            UUID investigationId,
            UUID sourceMessageId,
            String title,
            String statement,
            String rationale,
            EpistemicClassification epistemicClassification,
            HypothesisStatus status,
            String confidenceNote,
            List<StructuredCitationDto> supportingReferences,
            List<StructuredCitationDto> contradictingReferences,
            List<String> missingEvidence,
            List<String> recommendedChecks,
            String analystNotes,
            UUID reviewedById,
            Instant reviewedAt,
            String createdByModel,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record ReviewHypothesisRequest(
            @NotNull HypothesisStatus status,
            @Size(max = 2000) String analystNotes
    ) {}

    public record GenerateHypothesesResponse(
            UUID investigationId,
            int generatedCount,
            int existingCount,
            List<AiHypothesisDto> hypotheses
    ) {}

    public record InvestigationSummaryBriefDto(
            UUID investigationId,
            String referenceCode,
            String title,
            String executiveSummary,
            String technicalSummary,
            String timelineSummary,
            String evidenceSummary,
            String threatIntelligenceSummary,
            String attackReconstructionSummary,
            List<AiFindingDto> observedFindings,
            List<AiFindingDto> externalIntelligenceFindings,
            List<AiFindingDto> analyticalInferences,
            List<String> unresolvedQuestions,
            List<AiRecommendationDto> outstandingTasks,
            List<AiMitreReferenceDto> mitreReferences,
            ContextFreshnessDto dataFreshness
    ) {}

    public record AttackNarrativeStageDto(
            int stageOrder,
            String title,
            String explanation,
            String originType,
            String completenessNote,
            String timestampRange,
            List<StructuredCitationDto> supportingReferences
    ) {}

    public record AttackNarrativeDto(
            UUID investigationId,
            String overallCompleteness,
            boolean hasGapsOrUncertainties,
            String narrativeSummary,
            List<AttackNarrativeStageDto> stages,
            List<String> inferredLinksNote,
            List<String> externalIntelContext,
            List<String> gapsAndMissingEvidence,
            List<AiMitreReferenceDto> mitreReferences,
            ContextFreshnessDto dataFreshness
    ) {}

    public record AiProviderStatusDto(
            String providerName,
            String modelIdentifier,
            boolean configured,
            String mode,
            String contextFingerprint,
            List<String> missingContextWarnings
    ) {}
}
