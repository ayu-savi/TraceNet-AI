package com.tracenet.api.threatintel.dto;

import com.tracenet.domain.threatintel.*;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class ThreatIntelDtos {

    private ThreatIntelDtos() {}

    public record SampleLocationDto(
            UUID evidenceId,
            String evidenceFileName,
            UUID eventId,
            int rawRecordNumber,
            String field
    ) {}

    public record ProviderEnrichmentDto(
            UUID id,
            String providerName,
            String providerReferenceId,
            IntelligenceOrigin originClassification,
            ProviderResponseStatus responseStatus,
            IntelVerdict verdict,
            Integer reputationScore,
            BigDecimal confidenceScore,
            BigDecimal sourceReliability,
            List<String> tags,
            List<String> threatCategories,
            List<String> malwareFamilies,
            List<String> mitreTechniques,
            Map<String, Object> rawSummary,
            Instant providerFirstSeenUtc,
            Instant providerLastSeenUtc,
            Instant retrievedAt,
            Instant expiresAt,
            boolean stale,
            String errorMessage
    ) {}

    public record IndicatorSummaryDto(
            UUID id,
            UUID investigationId,
            UUID entityId,
            IndicatorType indicatorType,
            String normalizedValue,
            String rawValue,
            boolean publicRoutable,
            IpScope ipScope,
            IntelligenceOrigin originClassification,
            EnrichmentStatus enrichmentStatus,
            IntelVerdict aggregateVerdict,
            BigDecimal aggregateConfidence,
            boolean hasProviderConflict,
            int occurrenceCount,
            int evidenceCount,
            int providerResultCount,
            int staleProviderCount,
            boolean stale,
            List<String> providers,
            List<String> topTags,
            List<String> mitreTechniques,
            Instant firstSeenUtc,
            Instant lastSeenUtc,
            Instant lastEnrichedAt
    ) {}

    public record IndicatorDetailDto(
            UUID id,
            UUID investigationId,
            UUID entityId,
            IndicatorType indicatorType,
            String normalizedValue,
            String rawValue,
            boolean publicRoutable,
            IpScope ipScope,
            IntelligenceOrigin originClassification,
            EnrichmentStatus enrichmentStatus,
            IntelVerdict aggregateVerdict,
            BigDecimal aggregateConfidence,
            boolean hasProviderConflict,
            String assessmentRationale,
            int occurrenceCount,
            int evidenceCount,
            List<UUID> sourceEvidenceIds,
            List<SampleLocationDto> sampleLocations,
            Instant firstSeenUtc,
            Instant lastSeenUtc,
            Instant lastEnrichedAt,
            List<ProviderEnrichmentDto> providerResults
    ) {}

    public record ProviderStatusDto(
            String providerName,
            boolean enabled,
            boolean configured,
            Set<IndicatorType> supportedTypes,
            BigDecimal sourceReliability,
            int rateLimitPerMinute,
            String circuitState,
            String statusLabel
    ) {}

    public record ExternalMitreAssociationDto(
            String techniqueId,
            String originClassification,
            int indicatorCount,
            List<String> providers
    ) {}

    public record EnrichmentRunResponse(
            UUID id,
            UUID investigationId,
            EnrichmentTriggerSource triggerSource,
            EnrichmentStatus status,
            int indicatorsExtracted,
            int indicatorsEligible,
            int indicatorsEnriched,
            int indicatorsSkippedNonPublic,
            int indicatorsCacheHits,
            int providerFailures,
            Instant startedAt,
            Instant completedAt
    ) {}

    public record ThreatIntelSummaryDto(
            UUID investigationId,
            long totalIndicators,
            long publicIndicators,
            long nonPublicSkippedIndicators,
            long enrichedIndicators,
            long requiringAttentionIndicators,
            long conflictingIndicators,
            long staleIndicators,
            long noIntelligenceIndicators,
            long sharedAcrossAccessibleInvestigations,
            Map<String, Long> byVerdict,
            Map<String, Long> byType,
            Map<String, Long> byStatus,
            List<ExternalMitreAssociationDto> externalMitreAssociations,
            List<ProviderStatusDto> providers,
            EnrichmentRunResponse lastRun,
            boolean autoEnrichOnIngestion
    ) {}

    public record EnrichIndicatorsRequest(
            List<UUID> indicatorIds,
            Boolean refreshStale,
            List<String> providers
    ) {}
}
