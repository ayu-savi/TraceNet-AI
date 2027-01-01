package com.tracenet.service.threatintel;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.threatintel.dto.ThreatIntelDtos.*;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.config.ThreatIntelProperties;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationMember;
import com.tracenet.domain.investigation.InvestigationMemberRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.threatintel.*;
import com.tracenet.domain.user.Role;
import com.tracenet.service.threatintel.provider.ProviderExecutionGuard;
import com.tracenet.service.threatintel.provider.ProviderLookupResult;
import com.tracenet.service.threatintel.provider.ThreatIntelProvider;
import jakarta.persistence.criteria.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class ThreatIntelEnrichmentService {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelEnrichmentService.class);

    private final ThreatIntelProperties properties;
    private final List<ThreatIntelProvider> providers;
    private final ProviderExecutionGuard executionGuard;
    private final IocExtractionService extractionService;
    private final ThreatIntelAggregationService aggregationService;
    private final ThreatIndicatorRepository indicatorRepository;
    private final ThreatIntelEnrichmentRepository enrichmentRepository;
    private final EnrichmentRunRepository runRepository;
    private final InvestigationRepository investigationRepository;
    private final InvestigationMemberRepository memberRepository;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public ThreatIntelEnrichmentService(
            ThreatIntelProperties properties,
            List<ThreatIntelProvider> providers,
            ProviderExecutionGuard executionGuard,
            IocExtractionService extractionService,
            ThreatIntelAggregationService aggregationService,
            ThreatIndicatorRepository indicatorRepository,
            ThreatIntelEnrichmentRepository enrichmentRepository,
            EnrichmentRunRepository runRepository,
            InvestigationRepository investigationRepository,
            InvestigationMemberRepository memberRepository,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.properties = properties;
        this.providers = providers;
        this.executionGuard = executionGuard;
        this.extractionService = extractionService;
        this.aggregationService = aggregationService;
        this.indicatorRepository = indicatorRepository;
        this.enrichmentRepository = enrichmentRepository;
        this.runRepository = runRepository;
        this.investigationRepository = investigationRepository;
        this.memberRepository = memberRepository;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    public List<ProviderStatusDto> getProviderStatuses() {
        return providers.stream()
                .map(p -> {
                    String circuit = executionGuard.getCircuitState(p.providerName()).name();
                    String label;
                    if (!p.isEnabled()) {
                        label = "DISABLED";
                    } else if (!p.isConfigured()) {
                        label = "NOT_CONFIGURED";
                    } else if ("OPEN".equals(circuit)) {
                        label = "DEGRADED";
                    } else {
                        label = "CONFIGURED";
                    }
                    return new ProviderStatusDto(
                            p.providerName(),
                            p.isEnabled(),
                            p.isConfigured(),
                            p.supportedTypes(),
                            p.sourceReliability(),
                            p.rateLimitPerMinute(),
                            circuit,
                            label
                    );
                })
                .sorted(Comparator.comparing(ProviderStatusDto::providerName))
                .toList();
    }

    public IocExtractionService.ExtractedIocSummary extractOnly(UUID investigationId, UUID actorUserId) {
        ensureInvestigationExists(investigationId);
        IocExtractionService.ExtractedIocSummary summary = extractionService.extractForInvestigation(investigationId);
        logAudit(actorUserId, investigationId, "THREAT_INTEL_EXTRACTED", "INVESTIGATION",
                investigationId.toString(), Map.of(
                        "totalIndicators", summary.totalIndicators(),
                        "newlyCreated", summary.newlyCreated(),
                        "updated", summary.updated(),
                        "nonPublicSkipped", summary.nonPublicSkipped()
                ));
        return summary;
    }

    public EnrichmentRunResponse enrichInvestigation(
            UUID investigationId,
            UUID actorUserId,
            EnrichIndicatorsRequest request,
            EnrichmentTriggerSource triggerSource
    ) {
        ensureInvestigationExists(investigationId);
        boolean refreshStale = request != null && Boolean.TRUE.equals(request.refreshStale());
        Set<String> requestedProviders = normalizeRequestedProviders(request);
        Instant now = Instant.now();

        IocExtractionService.ExtractedIocSummary extracted = extractionService.extractForInvestigation(investigationId);

        EnrichmentRun run = new EnrichmentRun(investigationId, actorUserId, triggerSource);
        run.setIndicatorsExtracted(extracted.totalIndicators());
        run = runRepository.save(run);

        List<ThreatIndicator> candidates = selectCandidateIndicators(investigationId, request);
        List<ThreatIntelProvider> activeProviders = providers.stream()
                .filter(p -> requestedProviders.isEmpty() || requestedProviders.contains(p.providerName()))
                .toList();

        boolean anyConfiguredProvider = activeProviders.stream().anyMatch(p -> p.isEnabled() && p.isConfigured());
        int eligible = 0;
        int enriched = 0;
        int skippedNonPublic = 0;
        int cacheHits = 0;
        int providerFailures = 0;

        int maxPerRun = Math.max(1, properties.getMaxIndicatorsPerRun());
        List<UUID> candidateIds = candidates.stream().map(ThreatIndicator::getId).toList();
        Map<UUID, Map<String, ThreatIntelEnrichment>> existingEnrichments = loadEnrichmentMap(candidateIds);

        for (ThreatIndicator indicator : candidates) {
            if (!indicator.isPublicRoutable()) {
                skippedNonPublic++;
                indicator.setEnrichmentStatus(EnrichmentStatus.SKIPPED_NON_PUBLIC);
                indicatorRepository.save(indicator);
                continue;
            }
            if (eligible >= maxPerRun) {
                break;
            }
            eligible++;

            Map<String, ThreatIntelEnrichment> perProvider = existingEnrichments
                    .computeIfAbsent(indicator.getId(), k -> new HashMap<>());
            boolean indicatorTouched = false;

            for (ThreatIntelProvider provider : activeProviders) {
                if (!provider.supports(indicator.getIndicatorType()) || !provider.isEnabled()) {
                    continue;
                }

                ThreatIntelEnrichment existing = perProvider.get(provider.providerName());
                if (existing != null
                        && existing.getExpiresAt().isAfter(now)
                        && !refreshStale
                        && existing.getResponseStatus() != ProviderResponseStatus.NOT_CONFIGURED
                        && existing.getResponseStatus() != ProviderResponseStatus.ERROR
                        && existing.getResponseStatus() != ProviderResponseStatus.TIMEOUT) {
                    cacheHits++;
                    continue;
                }

                ProviderLookupResult result;
                if (!provider.isConfigured()) {
                    result = ProviderLookupResult.notConfigured(provider.providerName(), provider.sourceReliability());
                } else {
                    result = executionGuard.execute(provider, indicator.getIndicatorType(), indicator.getNormalizedValue());
                }

                if (result.status() == ProviderResponseStatus.ERROR
                        || result.status() == ProviderResponseStatus.TIMEOUT
                        || result.status() == ProviderResponseStatus.RATE_LIMITED) {
                    providerFailures++;
                }

                ThreatIntelEnrichment record = upsertEnrichment(indicator, existing, result, now);
                perProvider.put(provider.providerName(), record);
                indicatorTouched = true;
            }

            List<ThreatIntelEnrichment> allForIndicator = new ArrayList<>(perProvider.values());
            ThreatIntelAggregationService.AggregationOutcome outcome =
                    aggregationService.aggregate(indicator, allForIndicator, now);
            indicator.setAggregateVerdict(outcome.verdict());
            indicator.setAggregateConfidence(outcome.aggregateConfidence());
            indicator.setHasProviderConflict(outcome.hasConflict());
            indicator.setEnrichmentStatus(outcome.enrichmentStatus());
            if (indicatorTouched && anyConfiguredProvider) {
                indicator.setLastEnrichedAt(now);
                enriched++;
            }
            indicatorRepository.save(indicator);
        }

        EnrichmentStatus runStatus;
        if (eligible > 0 && !anyConfiguredProvider) {
            runStatus = EnrichmentStatus.NOT_CONFIGURED;
        } else if (providerFailures > 0 && enriched > 0) {
            runStatus = EnrichmentStatus.PARTIAL;
        } else if (providerFailures > 0 && enriched == 0 && cacheHits == 0) {
            runStatus = EnrichmentStatus.FAILED;
        } else {
            runStatus = EnrichmentStatus.COMPLETED;
        }

        run.setStatus(runStatus);
        run.setIndicatorsEligible(eligible);
        run.setIndicatorsEnriched(enriched);
        run.setIndicatorsSkippedNonPublic(skippedNonPublic);
        run.setIndicatorsCacheHits(cacheHits);
        run.setProviderFailures(providerFailures);
        run.setCompletedAt(Instant.now());
        run.setSummary(toJson(Map.of(
                "anyConfiguredProvider", anyConfiguredProvider,
                "maxIndicatorsPerRun", maxPerRun,
                "refreshStale", refreshStale
        )));
        run = runRepository.save(run);

        logAudit(actorUserId, investigationId, "THREAT_INTEL_ENRICHED", "ENRICHMENT_RUN",
                run.getId().toString(), Map.of(
                        "status", runStatus.name(),
                        "triggerSource", triggerSource.name(),
                        "eligible", eligible,
                        "enriched", enriched,
                        "cacheHits", cacheHits,
                        "skippedNonPublic", skippedNonPublic,
                        "providerFailures", providerFailures
                ));

        return toRunResponse(run);
    }

    @Transactional(readOnly = true)
    public Page<IndicatorSummaryDto> listIndicators(
            UUID investigationId,
            IndicatorType indicatorType,
            IntelVerdict verdict,
            EnrichmentStatus status,
            String providerFilter,
            String freshnessFilter,
            Boolean publicOnly,
            String search,
            Pageable pageable
    ) {
        ensureInvestigationExists(investigationId);
        Specification<ThreatIndicator> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (indicatorType != null) {
                predicates.add(cb.equal(root.get("indicatorType"), indicatorType));
            }
            if (verdict != null) {
                predicates.add(cb.equal(root.get("aggregateVerdict"), verdict));
            }
            if (status != null) {
                predicates.add(cb.equal(root.get("enrichmentStatus"), status));
            }
            if (Boolean.TRUE.equals(publicOnly)) {
                predicates.add(cb.isTrue(root.get("publicRoutable")));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("normalizedValue")), pattern),
                        cb.like(cb.lower(root.get("rawValue")), pattern)
                ));
            }
            if (StringUtils.hasText(providerFilter)) {
                String targetProvider = providerFilter.trim().toUpperCase(Locale.ROOT);
                jakarta.persistence.criteria.Subquery<UUID> provSub = query.subquery(UUID.class);
                jakarta.persistence.criteria.Root<ThreatIntelEnrichment> enrRoot = provSub.from(ThreatIntelEnrichment.class);
                provSub.select(enrRoot.get("indicatorId"))
                        .where(
                                cb.equal(enrRoot.get("indicatorId"), root.get("id")),
                                cb.equal(cb.upper(enrRoot.get("providerName")), targetProvider)
                        );
                predicates.add(cb.exists(provSub));
            }
            if (StringUtils.hasText(freshnessFilter)) {
                String f = freshnessFilter.trim().toUpperCase(Locale.ROOT);
                Instant cutoffNow = Instant.now();
                if ("UNENRICHED".equals(f)) {
                    jakarta.persistence.criteria.Subquery<UUID> anySub = query.subquery(UUID.class);
                    jakarta.persistence.criteria.Root<ThreatIntelEnrichment> enrRoot = anySub.from(ThreatIntelEnrichment.class);
                    anySub.select(enrRoot.get("indicatorId"))
                            .where(cb.equal(enrRoot.get("indicatorId"), root.get("id")));
                    predicates.add(cb.not(cb.exists(anySub)));
                } else if ("STALE".equals(f)) {
                    jakarta.persistence.criteria.Subquery<UUID> staleSub = query.subquery(UUID.class);
                    jakarta.persistence.criteria.Root<ThreatIntelEnrichment> enrRoot = staleSub.from(ThreatIntelEnrichment.class);
                    staleSub.select(enrRoot.get("indicatorId"))
                            .where(
                                    cb.equal(enrRoot.get("indicatorId"), root.get("id")),
                                    cb.lessThan(enrRoot.get("expiresAt"), cutoffNow),
                                    cb.notEqual(enrRoot.get("responseStatus"), ProviderResponseStatus.NOT_CONFIGURED)
                            );
                    predicates.add(cb.exists(staleSub));
                } else if ("FRESH".equals(f)) {
                    jakarta.persistence.criteria.Subquery<UUID> anySub = query.subquery(UUID.class);
                    jakarta.persistence.criteria.Root<ThreatIntelEnrichment> anyRoot = anySub.from(ThreatIntelEnrichment.class);
                    anySub.select(anyRoot.get("indicatorId"))
                            .where(cb.equal(anyRoot.get("indicatorId"), root.get("id")));

                    jakarta.persistence.criteria.Subquery<UUID> staleSub = query.subquery(UUID.class);
                    jakarta.persistence.criteria.Root<ThreatIntelEnrichment> staleRoot = staleSub.from(ThreatIntelEnrichment.class);
                    staleSub.select(staleRoot.get("indicatorId"))
                            .where(
                                    cb.equal(staleRoot.get("indicatorId"), root.get("id")),
                                    cb.lessThan(staleRoot.get("expiresAt"), cutoffNow),
                                    cb.notEqual(staleRoot.get("responseStatus"), ProviderResponseStatus.NOT_CONFIGURED)
                            );
                    predicates.add(cb.and(cb.exists(anySub), cb.not(cb.exists(staleSub))));
                }
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<ThreatIndicator> page = indicatorRepository.findAll(spec, pageable);
        Instant now = Instant.now();
        List<UUID> ids = page.getContent().stream().map(ThreatIndicator::getId).toList();
        Map<UUID, List<ThreatIntelEnrichment>> byIndicator = ids.isEmpty()
                ? Map.of()
                : enrichmentRepository.findByIndicatorIdIn(ids).stream()
                        .collect(Collectors.groupingBy(ThreatIntelEnrichment::getIndicatorId));

        List<IndicatorSummaryDto> mapped = page.getContent().stream()
                .map(ind -> toSummaryDto(ind, byIndicator.getOrDefault(ind.getId(), List.of()), now))
                .toList();

        return new PageImpl<>(mapped, pageable, page.getTotalElements());
    }

    @Transactional(readOnly = true)
    public IndicatorDetailDto getIndicatorDetail(UUID investigationId, UUID indicatorId) {
        ThreatIndicator indicator = indicatorRepository.findByIdAndInvestigationId(indicatorId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Indicator not found: " + indicatorId));
        Instant now = Instant.now();
        List<ThreatIntelEnrichment> enrichments = enrichmentRepository.findByIndicatorIdOrderByRetrievedAtDesc(indicatorId);
        ThreatIntelAggregationService.AggregationOutcome outcome =
                aggregationService.aggregate(indicator, enrichments, now);

        return new IndicatorDetailDto(
                indicator.getId(),
                indicator.getInvestigationId(),
                indicator.getEntityId(),
                indicator.getIndicatorType(),
                indicator.getNormalizedValue(),
                indicator.getRawValue(),
                indicator.isPublicRoutable(),
                indicator.getIpScope(),
                indicator.getOriginClassification(),
                indicator.getEnrichmentStatus(),
                indicator.getAggregateVerdict(),
                indicator.getAggregateConfidence(),
                indicator.isHasProviderConflict(),
                outcome.rationale(),
                indicator.getOccurrenceCount(),
                indicator.getEvidenceCount(),
                parseUuidList(indicator.getSourceEvidenceIds()),
                parseSampleLocations(indicator.getSampleLocations()),
                indicator.getFirstSeenUtc(),
                indicator.getLastSeenUtc(),
                indicator.getLastEnrichedAt(),
                enrichments.stream().map(e -> toProviderDto(e, now)).toList()
        );
    }

    @Transactional(readOnly = true)
    public ThreatIntelSummaryDto getSummary(UUID investigationId, UserPrincipal principal) {
        ensureInvestigationExists(investigationId);
        Instant now = Instant.now();
        List<ThreatIndicator> all = indicatorRepository.findByInvestigationId(investigationId);
        List<ThreatIntelEnrichment> enrichments = enrichmentRepository.findByInvestigationId(investigationId);
        Map<UUID, List<ThreatIntelEnrichment>> byIndicator = enrichments.stream()
                .collect(Collectors.groupingBy(ThreatIntelEnrichment::getIndicatorId));

        long publicCount = 0;
        long nonPublicSkipped = 0;
        long enrichedCount = 0;
        long attentionCount = 0;
        long conflictingCount = 0;
        long staleCount = 0;
        long noIntelCount = 0;

        Map<String, Long> byVerdict = new LinkedHashMap<>();
        Map<String, Long> byType = new LinkedHashMap<>();
        Map<String, Long> byStatus = new LinkedHashMap<>();

        // Track external MITRE references strictly labeled EXTERNAL_INTELLIGENCE
        Map<String, Set<UUID>> mitreIndicators = new LinkedHashMap<>();
        Map<String, Set<String>> mitreProviders = new LinkedHashMap<>();

        for (ThreatIndicator ind : all) {
            if (ind.isPublicRoutable()) publicCount++;
            else nonPublicSkipped++;

            if (ind.getLastEnrichedAt() != null) enrichedCount++;
            if (ind.isHasProviderConflict() || ind.getAggregateVerdict() == IntelVerdict.CONFLICTING) conflictingCount++;
            if (ind.getAggregateVerdict() == IntelVerdict.MALICIOUS
                    || ind.getAggregateVerdict() == IntelVerdict.SUSPICIOUS
                    || ind.getAggregateVerdict() == IntelVerdict.CONFLICTING) {
                attentionCount++;
            }
            if (ind.getAggregateVerdict() == IntelVerdict.NO_INTELLIGENCE) noIntelCount++;

            byVerdict.merge(ind.getAggregateVerdict().name(), 1L, Long::sum);
            byType.merge(ind.getIndicatorType().name(), 1L, Long::sum);
            byStatus.merge(ind.getEnrichmentStatus().name(), 1L, Long::sum);

            List<ThreatIntelEnrichment> indEnr = byIndicator.getOrDefault(ind.getId(), List.of());
            boolean anyStale = indEnr.stream().anyMatch(e -> e.getExpiresAt().isBefore(now)
                    && e.getResponseStatus() != ProviderResponseStatus.NOT_CONFIGURED);
            if (anyStale) staleCount++;

            for (ThreatIntelEnrichment e : indEnr) {
                for (String tech : parseStringList(e.getMitreTechniques())) {
                    mitreIndicators.computeIfAbsent(tech, k -> new LinkedHashSet<>()).add(ind.getId());
                    mitreProviders.computeIfAbsent(tech, k -> new LinkedHashSet<>()).add(e.getProviderName());
                }
            }
        }

        List<ExternalMitreAssociationDto> mitreAssociations = mitreIndicators.entrySet().stream()
                .map(entry -> new ExternalMitreAssociationDto(
                        entry.getKey(),
                        IntelligenceOrigin.EXTERNAL_INTELLIGENCE.name(),
                        entry.getValue().size(),
                        new ArrayList<>(mitreProviders.getOrDefault(entry.getKey(), Set.of()))
                ))
                .sorted(Comparator.comparingInt(ExternalMitreAssociationDto::indicatorCount).reversed()
                        .thenComparing(ExternalMitreAssociationDto::techniqueId))
                .toList();

        Set<UUID> accessibleIds = resolveAccessibleInvestigationIds(principal);
        long sharedCount = (accessibleIds.size() > 1 && publicCount > 0)
                ? indicatorRepository.countSharedAcrossAccessibleInvestigations(investigationId, accessibleIds)
                : 0L;

        EnrichmentRunResponse lastRun = runRepository
                .findFirstByInvestigationIdOrderByStartedAtDesc(investigationId)
                .map(this::toRunResponse)
                .orElse(null);

        return new ThreatIntelSummaryDto(
                investigationId,
                all.size(),
                publicCount,
                nonPublicSkipped,
                enrichedCount,
                attentionCount,
                conflictingCount,
                staleCount,
                noIntelCount,
                sharedCount,
                byVerdict,
                byType,
                byStatus,
                mitreAssociations,
                getProviderStatuses(),
                lastRun,
                properties.isAutoEnrichOnIngestion()
        );
    }

    public void triggerAutoEnrichmentIfEnabled(UUID investigationId) {
        if (!properties.isEnabled() || !properties.isAutoEnrichOnIngestion()) {
            return;
        }
        try {
            enrichInvestigation(investigationId, null, new EnrichIndicatorsRequest(null, false, null),
                    EnrichmentTriggerSource.AUTO_INGESTION);
        } catch (Exception ex) {
            log.warn("Auto threat intel enrichment failed for investigation {}: {}",
                    investigationId, ex.getMessage());
        }
    }

    private ThreatIntelEnrichment upsertEnrichment(
            ThreatIndicator indicator,
            ThreatIntelEnrichment existing,
            ProviderLookupResult result,
            Instant now
    ) {
        ThreatIntelEnrichment entity = existing != null ? existing : new ThreatIntelEnrichment();
        entity.setInvestigationId(indicator.getInvestigationId());
        entity.setIndicatorId(indicator.getId());
        entity.setProviderName(result.providerName());
        entity.setProviderReferenceId(result.providerReferenceId());
        entity.setOriginClassification(IntelligenceOrigin.EXTERNAL_INTELLIGENCE);
        entity.setResponseStatus(result.status());
        entity.setVerdict(result.verdict());
        entity.setReputationScore(result.reputationScore());
        entity.setConfidenceScore(result.confidenceScore());
        entity.setSourceReliability(result.sourceReliability());
        entity.setTags(toJson(result.tags()));
        entity.setThreatCategories(toJson(result.threatCategories()));
        entity.setMalwareFamilies(toJson(result.malwareFamilies()));
        entity.setMitreTechniques(toJson(result.mitreTechniques()));
        entity.setRawSummary(toJson(result.rawSummary()));
        entity.setProviderFirstSeenUtc(result.providerFirstSeenUtc());
        entity.setProviderLastSeenUtc(result.providerLastSeenUtc());
        entity.setRetrievedAt(now);

        long ttlMinutes = switch (result.status()) {
            case SUCCESS, NO_DATA -> Math.max(5, properties.getCacheTtlMinutes());
            case NOT_CONFIGURED -> 5;
            case RATE_LIMITED -> 15;
            default -> 10;
        };
        entity.setExpiresAt(now.plus(Duration.ofMinutes(ttlMinutes)));
        entity.setErrorMessage(result.errorMessage());
        return enrichmentRepository.save(entity);
    }

    private List<ThreatIndicator> selectCandidateIndicators(UUID investigationId, EnrichIndicatorsRequest request) {
        if (request != null && request.indicatorIds() != null && !request.indicatorIds().isEmpty()) {
            return indicatorRepository.findByInvestigationIdAndIdIn(investigationId, request.indicatorIds());
        }
        return indicatorRepository.findByInvestigationId(investigationId);
    }

    private Map<UUID, Map<String, ThreatIntelEnrichment>> loadEnrichmentMap(List<UUID> indicatorIds) {
        Map<UUID, Map<String, ThreatIntelEnrichment>> result = new HashMap<>();
        if (indicatorIds.isEmpty()) return result;
        for (ThreatIntelEnrichment e : enrichmentRepository.findByIndicatorIdIn(indicatorIds)) {
            result.computeIfAbsent(e.getIndicatorId(), k -> new HashMap<>()).put(e.getProviderName(), e);
        }
        return result;
    }

    private Set<String> normalizeRequestedProviders(EnrichIndicatorsRequest request) {
        if (request == null || request.providers() == null) return Set.of();
        return request.providers().stream()
                .filter(StringUtils::hasText)
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .collect(Collectors.toSet());
    }

    private boolean matchesProviderAndFreshness(IndicatorSummaryDto dto, String providerFilter, String freshnessFilter) {
        if (StringUtils.hasText(providerFilter)) {
            String target = providerFilter.trim().toUpperCase(Locale.ROOT);
            if (!dto.providers().contains(target)) return false;
        }
        if (StringUtils.hasText(freshnessFilter)) {
            String f = freshnessFilter.trim().toUpperCase(Locale.ROOT);
            return switch (f) {
                case "FRESH" -> dto.providerResultCount() > 0 && !dto.stale();
                case "STALE" -> dto.stale();
                case "UNENRICHED" -> dto.providerResultCount() == 0;
                default -> true;
            };
        }
        return true;
    }

    private IndicatorSummaryDto toSummaryDto(
            ThreatIndicator ind,
            List<ThreatIntelEnrichment> enrichments,
            Instant now
    ) {
        Set<String> providerNames = new LinkedHashSet<>();
        Set<String> tags = new LinkedHashSet<>();
        Set<String> mitre = new LinkedHashSet<>();
        int staleCount = 0;

        for (ThreatIntelEnrichment e : enrichments) {
            providerNames.add(e.getProviderName());
            if (e.getExpiresAt().isBefore(now) && e.getResponseStatus() != ProviderResponseStatus.NOT_CONFIGURED) {
                staleCount++;
            }
            for (String t : parseStringList(e.getTags())) {
                if (tags.size() < 6) tags.add(t);
            }
            mitre.addAll(parseStringList(e.getMitreTechniques()));
        }

        return new IndicatorSummaryDto(
                ind.getId(),
                ind.getInvestigationId(),
                ind.getEntityId(),
                ind.getIndicatorType(),
                ind.getNormalizedValue(),
                ind.getRawValue(),
                ind.isPublicRoutable(),
                ind.getIpScope(),
                ind.getOriginClassification(),
                ind.getEnrichmentStatus(),
                ind.getAggregateVerdict(),
                ind.getAggregateConfidence(),
                ind.isHasProviderConflict(),
                ind.getOccurrenceCount(),
                ind.getEvidenceCount(),
                enrichments.size(),
                staleCount,
                staleCount > 0,
                new ArrayList<>(providerNames),
                new ArrayList<>(tags),
                new ArrayList<>(mitre),
                ind.getFirstSeenUtc(),
                ind.getLastSeenUtc(),
                ind.getLastEnrichedAt()
        );
    }

    private ProviderEnrichmentDto toProviderDto(ThreatIntelEnrichment e, Instant now) {
        boolean stale = e.getExpiresAt().isBefore(now)
                && e.getResponseStatus() != ProviderResponseStatus.NOT_CONFIGURED;
        return new ProviderEnrichmentDto(
                e.getId(),
                e.getProviderName(),
                e.getProviderReferenceId(),
                e.getOriginClassification(),
                e.getResponseStatus(),
                e.getVerdict(),
                e.getReputationScore(),
                e.getConfidenceScore(),
                e.getSourceReliability(),
                parseStringList(e.getTags()),
                parseStringList(e.getThreatCategories()),
                parseStringList(e.getMalwareFamilies()),
                parseStringList(e.getMitreTechniques()),
                parseMap(e.getRawSummary()),
                e.getProviderFirstSeenUtc(),
                e.getProviderLastSeenUtc(),
                e.getRetrievedAt(),
                e.getExpiresAt(),
                stale,
                e.getErrorMessage()
        );
    }

    private EnrichmentRunResponse toRunResponse(EnrichmentRun run) {
        return new EnrichmentRunResponse(
                run.getId(),
                run.getInvestigationId(),
                run.getTriggerSource(),
                run.getStatus(),
                run.getIndicatorsExtracted(),
                run.getIndicatorsEligible(),
                run.getIndicatorsEnriched(),
                run.getIndicatorsSkippedNonPublic(),
                run.getIndicatorsCacheHits(),
                run.getProviderFailures(),
                run.getStartedAt(),
                run.getCompletedAt()
        );
    }

    private Set<UUID> resolveAccessibleInvestigationIds(UserPrincipal principal) {
        if (principal == null) return Set.of();
        boolean isAdmin = principal.getAuthorities().stream()
                .anyMatch(a -> Role.ROLE_ADMIN.name().equals(a.getAuthority()));
        if (isAdmin) {
            return investigationRepository.findAll().stream()
                    .map(Investigation::getId)
                    .collect(Collectors.toSet());
        }
        Set<UUID> ids = new HashSet<>();
        investigationRepository.findByLeadInvestigatorIdOrderByCreatedAtDesc(principal.getId())
                .forEach(inv -> ids.add(inv.getId()));
        memberRepository.findByUserId(principal.getId())
                .stream()
                .map(InvestigationMember::getInvestigationId)
                .forEach(ids::add);
        return ids;
    }

    private void ensureInvestigationExists(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
    }

    private void logAudit(
            UUID actorUserId,
            UUID investigationId,
            String action,
            String resourceType,
            String resourceId,
            Map<String, Object> details
    ) {
        auditLogRepository.save(new AuditLog(
                actorUserId,
                investigationId,
                action,
                resourceType,
                resourceId,
                "127.0.0.1",
                "tracenet-backend",
                toJson(details)
        ));
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }

    private List<String> parseStringList(String json) {
        if (!StringUtils.hasText(json)) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private List<UUID> parseUuidList(String json) {
        return parseStringList(json).stream()
                .map(s -> {
                    try {
                        return UUID.fromString(s);
                    } catch (Exception ex) {
                        return null;
                    }
                })
                .filter(Objects::nonNull)
                .toList();
    }

    private List<SampleLocationDto> parseSampleLocations(String json) {
        if (!StringUtils.hasText(json)) return List.of();
        try {
            List<Map<String, Object>> raw = objectMapper.readValue(json, new TypeReference<>() {});
            return raw.stream().map(m -> new SampleLocationDto(
                    tryUuid(m.get("evidenceId")),
                    String.valueOf(m.getOrDefault("evidenceFileName", "evidence")),
                    tryUuid(m.get("eventId")),
                    m.get("rawRecordNumber") instanceof Number n ? n.intValue() : 0,
                    String.valueOf(m.getOrDefault("field", "raw_payload"))
            )).toList();
        } catch (Exception ex) {
            return List.of();
        }
    }

    private Map<String, Object> parseMap(String json) {
        if (!StringUtils.hasText(json)) return Map.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return Map.of();
        }
    }

    private UUID tryUuid(Object obj) {
        if (obj == null) return null;
        try {
            return UUID.fromString(obj.toString());
        } catch (Exception ex) {
            return null;
        }
    }
}
