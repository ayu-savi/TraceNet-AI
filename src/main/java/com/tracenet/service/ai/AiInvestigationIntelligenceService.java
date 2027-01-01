package com.tracenet.service.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.*;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.AttackPathDto;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.AttackPathStepDto;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.MitreCoverageItem;
import com.tracenet.domain.ai.AiHypothesis;
import com.tracenet.domain.ai.AiHypothesisRepository;
import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.ai.HypothesisStatus;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.domain.threatintel.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Phase 12 Investigation Intelligence orchestrator covering:
 * - Provider status (credential-free)
 * - Structured Executive & Technical summaries
 * - Attack narrative grounded strictly in Phase 10 AttackReconstructionResponse
 * - Separated MITRE ATT&CK reasoning (OBSERVED / ANALYTICAL_INFERENCE / EXTERNAL_INTELLIGENCE)
 * - Traceable, investigation-specific analyst recommendations
 * - Evidence-backed, analyst-reviewable hypotheses persisted in ai_hypotheses
 */
@Service
public class AiInvestigationIntelligenceService {

    private static final Set<RelationshipType> INFERRED_TYPES = Set.of(
            RelationshipType.BRUTE_FORCE_TARGET,
            RelationshipType.LOGIN_AFTER_FAILURE,
            RelationshipType.PIVOTED_TO
    );

    private final InvestigationRepository investigationRepository;
    private final InvestigationContextEngine contextEngine;
    private final AiHypothesisRepository hypothesisRepository;
    private final AuditLogRepository auditLogRepository;
    private final LlmClient llmClient;
    private final ObjectMapper objectMapper;

    public AiInvestigationIntelligenceService(
            InvestigationRepository investigationRepository,
            InvestigationContextEngine contextEngine,
            AiHypothesisRepository hypothesisRepository,
            AuditLogRepository auditLogRepository,
            LlmClient llmClient,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.contextEngine = contextEngine;
        this.hypothesisRepository = hypothesisRepository;
        this.auditLogRepository = auditLogRepository;
        this.llmClient = llmClient;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public AiProviderStatusDto getStatus(UUID investigationId) {
        InvestigationContextEngine.AssembledContext ctx =
                contextEngine.assemble(investigationId, "status check", null);
        boolean configured = llmClient.isConfigured();
        return new AiProviderStatusDto(
                configured ? "GEMINI" : "OFFLINE_GROUNDED",
                llmClient.configuredModelIdentifier(),
                configured,
                configured ? "LIVE_LLM_GROUNDED" : "DETERMINISTIC_OFFLINE",
                ctx.freshness().contextFingerprint(),
                ctx.freshness().missingContextNotes()
        );
    }

    @Transactional(readOnly = true)
    public InvestigationSummaryBriefDto generateSummary(UUID investigationId) {
        InvestigationContextEngine.AssembledContext ctx =
                contextEngine.assemble(investigationId, "executive technical summary", null);

        List<AiFindingDto> observed = new ArrayList<>();
        List<AiFindingDto> external = new ArrayList<>();
        List<AiFindingDto> inferred = new ArrayList<>();
        List<String> unresolved = new ArrayList<>(ctx.freshness().missingContextNotes());

        int obsIdx = 1;
        for (Evidence ev : ctx.evidenceList().stream().limit(5).toList()) {
            observed.add(new AiFindingDto(
                    "OBS-" + obsIdx++,
                    "Evidence artifact: " + ev.getFileName(),
                    "Ingested " + ev.getFileType() + " artifact (status: " + ev.getStatus() + ").",
                    EpistemicClassification.OBSERVED,
                    List.of(evidenceRef(ev)),
                    List.of(),
                    "Directly recorded in CAS evidence vault.",
                    ev.getUploadedAt() != null ? ev.getUploadedAt().toString() : null,
                    ev.getStatus() == EvidenceStatus.FAILED ? "Inspect failure reason and retry ingestion." : "Review extracted events."
            ));
        }

        int extIdx = 1;
        for (ThreatIndicator ind : ctx.indicators().stream()
                .filter(i -> i.getAggregateVerdict() == IntelVerdict.MALICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.SUSPICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.CONFLICTING)
                .limit(5).toList()) {
            List<ThreatIntelEnrichment> enrs = ctx.enrichmentsByIndicator().getOrDefault(ind.getId(), List.of());
            String provList = enrs.stream().map(ThreatIntelEnrichment::getProviderName)
                    .distinct().collect(Collectors.joining(", "));
            external.add(new AiFindingDto(
                    "EXT-" + extIdx++,
                    ind.getIndicatorType() + " " + ind.getNormalizedValue() + " (" + ind.getAggregateVerdict() + ")",
                    "External threat intelligence (" + (provList.isEmpty() ? "providers" : provList)
                            + ") flagged this " + indicatorScopeLabel(ind) + " as " + ind.getAggregateVerdict()
                            + ". External reputation alone does not confirm local compromise.",
                    EpistemicClassification.EXTERNAL_INTELLIGENCE,
                    List.of(indicatorRef(ind, provList)),
                    ind.isHasProviderConflict() ? List.of(indicatorRef(ind, "CONFLICTING_PROVIDER")) : List.of(),
                    ind.getAggregateConfidence() != null
                            ? "Weighted provider confidence: " + ind.getAggregateConfidence()
                            : "Numeric confidence not supplied by provider(s).",
                    ind.getLastEnrichedAt() != null ? ind.getLastEnrichedAt().toString() : null,
                    ind.isHasProviderConflict() ? "Manually reconcile conflicting provider reports." : "Correlate with local observed events."
            ));
        }

        int infIdx = 1;
        for (Alert a : ctx.alerts().stream().limit(5).toList()) {
            inferred.add(new AiFindingDto(
                    "INF-" + infIdx++,
                    a.getTitle() + " (" + a.getRuleCode() + ")",
                    a.getDescription() + " [Status: " + a.getStatus() + ", heuristic risk score: " + a.getRiskScore() + "/100].",
                    EpistemicClassification.ANALYTICAL_INFERENCE,
                    List.of(alertRef(a)),
                    List.of(),
                    "Rule-based correlation inference with logarithmic duplicate damping; heuristic score is not confirmed fact.",
                    a.getCreatedAt() != null ? a.getCreatedAt().toString() : null,
                    a.getStatus() == AlertStatus.OPEN ? "Triage alert and verify raw supporting events." : "Review triage decision."
            ));
        }

        if (ctx.alerts().isEmpty()) {
            unresolved.add("No threat alerts exist yet; attacker impact and lateral scope remain UNKNOWN.");
        }
        if (ctx.indicators().stream().anyMatch(i -> i.getAggregateVerdict() == IntelVerdict.CONFLICTING)) {
            unresolved.add("Conflicting external threat intelligence verdicts require analyst verification.");
        }

        AttackReconstructionResponse recon = ctx.reconstruction();
        String timelineSummary;
        if (ctx.relevantEvents().isEmpty()) {
            timelineSummary = "No parsed UTC events are available to reconstruct a timeline yet.";
        } else {
            Instant earliest = ctx.relevantEvents().stream()
                    .map(ForensicEvent::getTimestampUtc).filter(Objects::nonNull)
                    .min(Comparator.naturalOrder()).orElse(null);
            Instant latest = ctx.relevantEvents().stream()
                    .map(ForensicEvent::getTimestampUtc).filter(Objects::nonNull)
                    .max(Comparator.naturalOrder()).orElse(null);
            timelineSummary = ctx.freshness().eventCount() + " parsed forensic event(s) spanning "
                    + (earliest != null ? earliest : "unknown") + " to " + (latest != null ? latest : "unknown") + ".";
        }

        String evidenceSummary = ctx.freshness().evidenceCount() + " artifact(s) total: "
                + ctx.freshness().analyzedEvidenceCount() + " analyzed, "
                + ctx.freshness().failedEvidenceCount() + " failed/missing.";

        long attentionIocs = ctx.indicators().stream()
                .filter(i -> i.getAggregateVerdict() == IntelVerdict.MALICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.SUSPICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.CONFLICTING)
                .count();
        String intelSummary = ctx.indicators().size() + " extracted indicator(s), "
                + attentionIocs + " requiring attention, "
                + ctx.freshness().staleIndicatorCount() + " stale cache entry(s).";

        String reconSummary = recon.attackPaths().isEmpty()
                ? "No multi-step correlated attack paths have been reconstructed yet."
                : recon.attackPaths().size() + " reconstructed path(s) across "
                  + recon.nodes().size() + " entities and " + recon.edges().size() + " relationships. "
                  + recon.attackPaths().stream().filter(p -> !"COMPLETE".equals(p.completeness())).count()
                  + " path(s) contain inferred steps or gaps.";

        String execSummary = ctx.freshness().evidenceCount() == 0
                ? "Case " + ctx.referenceCode() + " has no ingested evidence yet. Investigative conclusions are currently UNKNOWN."
                : "Case " + ctx.referenceCode() + " (" + ctx.status() + ", priority " + ctx.priority() + ") contains "
                  + ctx.freshness().evidenceCount() + " evidence artifact(s), "
                  + ctx.freshness().eventCount() + " parsed event(s), "
                  + ctx.alerts().size() + " alert(s), and "
                  + attentionIocs + " externally flagged indicator(s). Direct observations, external reputation, and rule inferences remain strictly separated below.";

        String techSummary = "Entities: " + ctx.freshness().entityCount()
                + " | Relationships: " + ctx.relationships().size()
                + " | Reconstructed paths: " + recon.attackPaths().size()
                + " | MITRE refs: " + buildMitreReferences(ctx).size() + ".";

        return new InvestigationSummaryBriefDto(
                investigationId,
                ctx.referenceCode(),
                ctx.title(),
                execSummary,
                techSummary,
                timelineSummary,
                evidenceSummary,
                intelSummary,
                reconSummary,
                observed,
                external,
                inferred,
                unresolved.stream().distinct().toList(),
                buildRecommendations(ctx),
                buildMitreReferences(ctx),
                ctx.freshness()
        );
    }

    @Transactional(readOnly = true)
    public AttackNarrativeDto generateAttackNarrative(UUID investigationId) {
        InvestigationContextEngine.AssembledContext ctx =
                contextEngine.assemble(investigationId, "attack reconstruction narrative", null);
        AttackReconstructionResponse recon = ctx.reconstruction();

        if (recon.attackPaths().isEmpty()) {
            List<String> gaps = new ArrayList<>(ctx.freshness().missingContextNotes());
            gaps.add("No multi-step correlated attack path exists yet; sequence remains UNKNOWN.");
            return new AttackNarrativeDto(
                    investigationId,
                    "UNCERTAIN",
                    true,
                    "Insufficient correlated relationships to build a multi-step attack narrative without fabricating missing stages.",
                    List.of(),
                    List.of(),
                    buildExternalIntelContextLines(ctx),
                    gaps.stream().distinct().toList(),
                    buildMitreReferences(ctx),
                    ctx.freshness()
            );
        }

        AttackPathDto primary = recon.attackPaths().get(0);
        List<AttackNarrativeStageDto> stages = new ArrayList<>();
        List<String> inferredNotes = new ArrayList<>();
        List<String> gaps = new ArrayList<>();

        for (AttackPathStepDto step : primary.steps()) {
            List<StructuredCitationDto> refs = step.supportingEventIds().stream()
                    .limit(4)
                    .map(id -> new StructuredCitationDto(
                            "event",
                            id.toString(),
                            "Supporting event (" + step.relationshipType() + ")",
                            EpistemicClassification.OBSERVED,
                            null,
                            null,
                            step.firstSeenUtc(),
                            true
                    ))
                    .toList();

            String range = (step.firstSeenUtc() != null ? step.firstSeenUtc() : "?")
                    + " → " + (step.lastSeenUtc() != null ? step.lastSeenUtc() : "?");
            String completenessNote = step.hasMissingEvidence()
                    ? "Missing direct supporting event link — treat as uncertain."
                    : "INFERRED".equals(step.evidenceOrigin())
                    ? "Inferred by deterministic rule " + (step.ruleCode() != null ? step.ruleCode() : step.relationshipType()) + "; not a raw single-log observation."
                    : "Directly supported by observed event(s).";

            if ("INFERRED".equals(step.evidenceOrigin())) {
                inferredNotes.add("Step " + step.stepOrder() + " (" + step.sourceLabel() + " → " + step.targetLabel() + "): " + completenessNote);
            }
            if (step.hasMissingEvidence()) {
                gaps.add("Step " + step.stepOrder() + " lacks direct supporting event linkage.");
            }

            stages.add(new AttackNarrativeStageDto(
                    step.stepOrder(),
                    step.sourceLabel() + " → " + step.targetLabel() + " (" + step.relationshipType() + ")",
                    step.explanation() + " — " + step.whyIncluded(),
                    step.evidenceOrigin(),
                    completenessNote,
                    range,
                    refs
            ));
        }

        if (!primary.chronologicallyOrdered()) {
            gaps.add("Primary path timestamps are not strictly chronological; ordering may reflect concurrent or incomplete logging.");
        }
        if (StringUtils.hasText(primary.uncertaintyNote())) {
            gaps.add(primary.uncertaintyNote());
        }
        if (recon.eventsTruncated()) {
            gaps.add("Reconstruction event list was truncated; review full timeline for omitted events.");
        }

        boolean hasGaps = !"COMPLETE".equals(primary.completeness()) || !gaps.isEmpty();
        String narrative = "Primary reconstructed path \"" + primary.title()
                + "\" carries completeness=" + primary.completeness()
                + " (overall confidence=" + primary.overallConfidence()
                + ", chronological=" + primary.chronologicallyOrdered()
                + "). " + stages.size() + " stage(s) documented below without inventing intermediate actions.";

        return new AttackNarrativeDto(
                investigationId,
                primary.completeness(),
                hasGaps,
                narrative,
                stages,
                inferredNotes,
                buildExternalIntelContextLines(ctx),
                gaps.stream().distinct().toList(),
                buildMitreReferences(ctx),
                ctx.freshness()
        );
    }

    @Transactional(readOnly = true)
    public List<AiRecommendationDto> getRecommendations(UUID investigationId) {
        InvestigationContextEngine.AssembledContext ctx =
                contextEngine.assemble(investigationId, "recommended next steps", null);
        return buildRecommendations(ctx);
    }

    @Transactional(readOnly = true)
    public List<AiHypothesisDto> listHypotheses(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        return hypothesisRepository.findByInvestigationIdOrderByCreatedAtDesc(investigationId).stream()
                .map(this::toHypothesisDto)
                .toList();
    }

    @Transactional
    public GenerateHypothesesResponse generateHypotheses(UUID investigationId, UUID actorUserId) {
        InvestigationContextEngine.AssembledContext ctx =
                contextEngine.assemble(investigationId, "hypotheses", null);

        List<AiHypothesis> existing = hypothesisRepository.findByInvestigationIdOrderByCreatedAtDesc(investigationId);
        Set<String> existingTitles = existing.stream()
                .map(h -> h.getTitle().toLowerCase(Locale.ROOT))
                .collect(Collectors.toSet());

        List<AiHypothesis> created = new ArrayList<>();

        // Pattern 1: Brute force + valid login / credential abuse alerts
        boolean hasAuthFailure = ctx.alerts().stream().anyMatch(a -> "R-AUTH-001".equals(a.getRuleCode()));
        boolean hasLoginAfterFail = ctx.alerts().stream().anyMatch(a -> "R-AUTH-002".equals(a.getRuleCode()));
        if (hasAuthFailure || hasLoginAfterFail) {
            List<StructuredCitationDto> refs = ctx.alerts().stream()
                    .filter(a -> "R-AUTH-001".equals(a.getRuleCode()) || "R-AUTH-002".equals(a.getRuleCode()))
                    .map(this::alertRef)
                    .toList();
            tryCreateHypothesis(created, existingTitles, investigationId,
                    "Possible credential compromise via repeated authentication attempts",
                    "Authentication failure patterns" + (hasLoginAfterFail ? " followed by a successful login" : "")
                            + " suggest possible credential abuse or password spraying.",
                    "Generated deterministically from correlated R-AUTH-001/R-AUTH-002 alerts.",
                    refs,
                    List.of("Confirm whether MFA/SSO logs or legitimate admin automation explain the login.",
                            "Verify source host identity and post-login session activity."),
                    List.of("Inspect raw auth records for user agent/key fingerprint", "Review Timeline around login timestamp"),
                    created);
        }

        // Pattern 2: Lateral movement / pivot path
        for (AttackPathDto path : ctx.reconstruction().attackPaths().stream()
                .filter(AttackPathDto::hasInferredSteps).limit(1).toList()) {
            List<StructuredCitationDto> refs = path.supportingEventIds().stream().limit(4)
                    .map(id -> new StructuredCitationDto("event", id.toString(), "Path event",
                            EpistemicClassification.OBSERVED, null, null, null, true))
                    .toList();
            tryCreateHypothesis(created, existingTitles, investigationId,
                    "Possible lateral movement along reconstructed path",
                    "Path \"" + path.title() + "\" contains inferred step(s) requiring verification (" + path.completeness() + ").",
                    "Inferred graph connectivity does not prove attacker intent or interactive compromise.",
                    refs,
                    List.of("Collect endpoint process execution logs and outbound firewall flows on intermediate hosts.",
                            "Verify whether observed connections match scheduled admin or backup tasks."),
                    List.of("Open Attack Reconstruction and inspect inferred dashed edges", "Verify raw timestamps for strict causality"),
                    created);
        }

        // Pattern 3: External threat intel matches / conflicts
        for (ThreatIndicator ind : ctx.indicators().stream()
                .filter(i -> i.getAggregateVerdict() == IntelVerdict.MALICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.CONFLICTING)
                .limit(2).toList()) {
            String title = "External reputation flag on " + ind.getNormalizedValue() + " requires local corroboration";
            List<ThreatIntelEnrichment> enrs = ctx.enrichmentsByIndicator().getOrDefault(ind.getId(), List.of());
            String provs = enrs.stream().map(ThreatIntelEnrichment::getProviderName).distinct().collect(Collectors.joining(", "));
            tryCreateHypothesis(created, existingTitles, investigationId,
                    title,
                    capitalize(indicatorScopeLabel(ind)) + " " + ind.getNormalizedValue() + " has external verdict " + ind.getAggregateVerdict()
                            + (ind.isHasProviderConflict() ? " with conflicting provider signals." : "."),
                    "External threat intelligence indicates historical reputation risk, not confirmed local payload execution or C2.",
                    List.of(indicatorRef(ind, provs)),
                    List.of("Full packet capture or proxy payload inspection showing actual data transfer",
                            "Endpoint EDR process attribution for the process contacting this indicator"),
                    List.of("Inspect indicator provenance inside Threat Intel tab", "Re-check stale provider entries"),
                    created);
        }

        if (!created.isEmpty()) {
            hypothesisRepository.saveAll(created);
            auditLogRepository.save(new AuditLog(
                    actorUserId,
                    investigationId,
                    "AI_HYPOTHESES_GENERATED",
                    "INVESTIGATION",
                    investigationId.toString(),
                    "127.0.0.1",
                    "tracenet-ai",
                    toJson(Map.of("generatedCount", created.size(), "model", llmClient.configuredModelIdentifier()))
            ));
        }

        List<AiHypothesisDto> all = hypothesisRepository.findByInvestigationIdOrderByCreatedAtDesc(investigationId)
                .stream().map(this::toHypothesisDto).toList();
        return new GenerateHypothesesResponse(investigationId, created.size(), existing.size(), all);
    }

    @Transactional
    public AiHypothesisDto reviewHypothesis(
            UUID investigationId,
            UUID hypothesisId,
            ReviewHypothesisRequest request,
            UUID reviewerId
    ) {
        AiHypothesis hyp = hypothesisRepository.findByIdAndInvestigationId(hypothesisId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Hypothesis not found: " + hypothesisId));

        hyp.setStatus(request.status());
        hyp.setAnalystNotes(request.analystNotes());
        hyp.setReviewedById(reviewerId);
        hyp.setReviewedAt(Instant.now());
        hyp = hypothesisRepository.save(hyp);

        auditLogRepository.save(new AuditLog(
                reviewerId,
                investigationId,
                "AI_HYPOTHESIS_REVIEWED",
                "AI_HYPOTHESIS",
                hypothesisId.toString(),
                "127.0.0.1",
                "tracenet-ai",
                toJson(Map.of("status", request.status().name()))
        ));

        return toHypothesisDto(hyp);
    }

    public List<AiRecommendationDto> buildRecommendations(InvestigationContextEngine.AssembledContext ctx) {
        List<AiRecommendationDto> recs = new ArrayList<>();
        int idx = 1;

        if (ctx.evidenceList().isEmpty()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Ingest initial forensic evidence",
                    "No evidence artifacts exist in this investigation yet.",
                    "AI analysis, attack reconstruction, and IOC enrichment require ingested primary evidence.",
                    "HIGH",
                    "Unlocks timeline, graph, threat assessment, and grounded Q&A.",
                    "Upload auth, network, CSV, or JSON/NDJSON logs.",
                    "evidence",
                    List.of()
            ));
            return recs;
        }

        for (Evidence failed : ctx.evidenceList().stream()
                .filter(e -> e.getStatus() == EvidenceStatus.FAILED || e.getStatus() == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD)
                .limit(2).toList()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Recover failed evidence artifact: " + failed.getFileName(),
                    "Artifact status is " + failed.getStatus() + ".",
                    "Missing parsed logs may hide critical attack stages or contradicting evidence.",
                    "HIGH",
                    "Restores completeness of timeline and correlation analysis.",
                    "Inspect parser error and retry ingestion in Evidence Vault.",
                    "evidence",
                    List.of(evidenceRef(failed))
            ));
        }

        for (ThreatIndicator ind : ctx.indicators().stream()
                .filter(ThreatIndicator::isHasProviderConflict).limit(2).toList()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Reconcile conflicting threat intel for " + ind.getNormalizedValue(),
                    "External providers returned disagreeing verdicts for this " + indicatorScopeLabel(ind) + ".",
                    "Prevents false-positive escalation or premature dismissal of an indicator.",
                    "HIGH",
                    "Establishes defensible attribution before reporting.",
                    "Review individual provider details and corroborate against local raw events.",
                    "threat-intel",
                    List.of(indicatorRef(ind, "CONFLICTING"))
            ));
        }

        if (ctx.freshness().staleIndicatorCount() > 0) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Refresh " + ctx.freshness().staleIndicatorCount() + " stale threat intel record(s)",
                    "Cached provider lookups have expired beyond the configured TTL.",
                    "Threat feed reputation changes frequently; stale caches can miss newly flagged C2 infrastructure.",
                    "MEDIUM",
                    "Ensures decisions reflect current external threat intelligence.",
                    "Click Refresh Stale in the Threat Intel tab.",
                    "threat-intel",
                    List.of()
            ));
        }

        for (Alert openAlert : ctx.alerts().stream()
                .filter(a -> a.getStatus() == AlertStatus.OPEN
                        && (a.getSeverity() == AlertSeverity.CRITICAL || a.getSeverity() == AlertSeverity.HIGH))
                .limit(2).toList()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Triage " + openAlert.getSeverity() + " alert: " + openAlert.getTitle(),
                    "Heuristic risk score " + openAlert.getRiskScore() + "/100 (" + openAlert.getRuleCode() + ").",
                    "High-severity open findings require analyst validation against raw supporting logs.",
                    openAlert.getSeverity() == AlertSeverity.CRITICAL ? "CRITICAL" : "HIGH",
                    "Reduces unreviewed high-risk exposure.",
                    "Inspect supporting events and acknowledge/dismiss/resolve in Threats tab.",
                    "threats",
                    List.of(alertRef(openAlert))
            ));
        }

        for (AttackPathDto path : ctx.reconstruction().attackPaths().stream()
                .filter(p -> !"COMPLETE".equals(p.completeness())).limit(1).toList()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx++,
                    "Investigate incomplete attack path: " + path.title(),
                    path.uncertaintyNote(),
                    "Incomplete or inferred stages must not be reported as proven sequence.",
                    "MEDIUM",
                    "Clarifies whether intermediate pivot actually occurred.",
                    "Open Attack Reconstruction and examine dashed inferred steps and linked events.",
                    "reconstruction",
                    List.of()
            ));
        }

        if (recs.isEmpty()) {
            recs.add(new AiRecommendationDto(
                    "REC-" + idx,
                    "Generate forensic summary report after review",
                    "Core artifacts, entities, and alerts are present without failed ingestions or active conflicts.",
                    "Creates a SHA-256-verified snapshot for stakeholder review and archival.",
                    "LOW",
                    "Preserves audit-ready findings.",
                    "Verify key findings in Overview/Reports tab.",
                    "reports",
                    List.of()
            ));
        }
        return recs;
    }

    public List<AiMitreReferenceDto> buildMitreReferences(InvestigationContextEngine.AssembledContext ctx) {
        Map<String, AiMitreReferenceDto> refs = new LinkedHashMap<>();

        for (MitreCoverageItem cov : ctx.reconstruction().mitreCoverage()) {
            String cls = switch (cov.associationType()) {
                case "OBSERVED" -> "OBSERVED_TECHNIQUE";
                case "INFERRED" -> "INFERRED_TECHNIQUE";
                default -> "INFERRED_TECHNIQUE";
            };
            String missingNote = "OBSERVED".equals(cov.associationType())
                    ? "Directly linked to observed event(s); verify full scope."
                    : "Inferred by correlation rule(s); inspect supporting raw events before confirming.";
            refs.putIfAbsent("LOCAL|" + cov.techniqueId(), new AiMitreReferenceDto(
                    cov.techniqueId(),
                    cov.techniqueName(),
                    cov.tactic(),
                    cls,
                    "Local investigation evidence/correlation (" + cov.associationType() + ")",
                    missingNote
            ));
        }

        // External intelligence MITRE tags stay strictly separate!
        for (List<ThreatIntelEnrichment> list : ctx.enrichmentsByIndicator().values()) {
            for (ThreatIntelEnrichment e : list) {
                for (String techId : parseStrings(e.getMitreTechniques())) {
                    refs.putIfAbsent("EXT|" + techId, new AiMitreReferenceDto(
                            techId,
                            "External reported technique",
                            "External Intelligence",
                            "EXTERNALLY_REPORTED_TECHNIQUE",
                            "External provider: " + e.getProviderName() + " (EXTERNAL_INTELLIGENCE)",
                            "External association does NOT prove this technique executed on local systems."
                    ));
                }
            }
        }

        return new ArrayList<>(refs.values());
    }

    private void tryCreateHypothesis(
            List<AiHypothesis> target,
            Set<String> existingTitles,
            UUID investigationId,
            String title,
            String statement,
            String rationale,
            List<StructuredCitationDto> supporting,
            List<String> missingEvidence,
            List<String> recommendedChecks,
            List<AiHypothesis> unused
    ) {
        if (!existingTitles.add(title.toLowerCase(Locale.ROOT))) return;
        AiHypothesis h = new AiHypothesis();
        h.setInvestigationId(investigationId);
        h.setTitle(title);
        h.setStatement(statement);
        h.setRationale(rationale);
        h.setEpistemicClassification(EpistemicClassification.UNVERIFIED_HYPOTHESIS);
        h.setStatus(HypothesisStatus.UNVERIFIED);
        h.setConfidenceNote("Candidate hypothesis generated from active investigation signals; requires analyst verification.");
        h.setSupportingReferences(toJson(supporting));
        h.setContradictingReferences("[]");
        h.setMissingEvidence(toJson(missingEvidence));
        h.setRecommendedChecks(toJson(recommendedChecks));
        h.setCreatedByModel(llmClient.configuredModelIdentifier());
        target.add(h);
    }

    private List<String> buildExternalIntelContextLines(InvestigationContextEngine.AssembledContext ctx) {
        return ctx.indicators().stream()
                .filter(i -> i.getAggregateVerdict() == IntelVerdict.MALICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.SUSPICIOUS
                        || i.getAggregateVerdict() == IntelVerdict.CONFLICTING)
                .limit(5)
                .map(i -> i.getIndicatorType() + " " + i.getNormalizedValue() + " → " + i.getAggregateVerdict()
                        + " (EXTERNAL_INTELLIGENCE; not added as an observed graph event)")
                .toList();
    }

    private StructuredCitationDto evidenceRef(Evidence ev) {
        return new StructuredCitationDto("evidence", ev.getId().toString(), ev.getFileName(),
                EpistemicClassification.OBSERVED, ev.getFileName(), null, ev.getUploadedAt(), true);
    }

    private StructuredCitationDto alertRef(Alert a) {
        return new StructuredCitationDto("alert", a.getId().toString(), a.getTitle(),
                EpistemicClassification.ANALYTICAL_INFERENCE, null, null, a.getCreatedAt(), false);
    }

    private String indicatorScopeLabel(ThreatIndicator ind) {
        if (ind.isPublicRoutable()) {
            return "public indicator";
        }
        String scope = ind.getIpScope() != null ? ind.getIpScope().name() : "NON_PUBLIC";
        return "non-public indicator (" + scope + ")";
    }

    private String capitalize(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return Character.toUpperCase(value.charAt(0)) + value.substring(1);
    }

    private StructuredCitationDto indicatorRef(ThreatIndicator ind, String provider) {
        return new StructuredCitationDto("indicator", ind.getId().toString(), ind.getNormalizedValue(),
                EpistemicClassification.EXTERNAL_INTELLIGENCE, null, provider, ind.getLastEnrichedAt(), false);
    }

    private AiHypothesisDto toHypothesisDto(AiHypothesis h) {
        return new AiHypothesisDto(
                h.getId(),
                h.getInvestigationId(),
                h.getSourceMessageId(),
                h.getTitle(),
                h.getStatement(),
                h.getRationale(),
                h.getEpistemicClassification(),
                h.getStatus(),
                h.getConfidenceNote(),
                parseRefs(h.getSupportingReferences()),
                parseRefs(h.getContradictingReferences()),
                parseStrings(h.getMissingEvidence()),
                parseStrings(h.getRecommendedChecks()),
                h.getAnalystNotes(),
                h.getReviewedById(),
                h.getReviewedAt(),
                h.getCreatedByModel(),
                h.getCreatedAt(),
                h.getUpdatedAt()
        );
    }

    private List<StructuredCitationDto> parseRefs(String json) {
        if (!StringUtils.hasText(json)) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private List<String> parseStrings(String json) {
        if (!StringUtils.hasText(json)) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "[]";
        }
    }
}
