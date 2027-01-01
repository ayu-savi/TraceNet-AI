package com.tracenet.service.ai;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.ContextFreshnessDto;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.AttackPathDto;
import com.tracenet.domain.ai.AiMessage;
import com.tracenet.domain.ai.AiMessageRepository;
import com.tracenet.domain.ai.QuestionIntent;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.domain.threatintel.*;
import com.tracenet.service.reconstruction.AttackReconstructionService;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Phase 12 Investigation Context Engine.
 * Assembles a bounded, hybrid-retrieved (exact indicator + MITRE + keyword + severity/recency),
 * strictly investigation-scoped context integrating evidence provenance, events, entities,
 * relationships, alerts, external threat intelligence, attack reconstruction, and bounded
 * conversation history. All untrusted data is fenced and sanitized against prompt injection.
 */
@Service
public class InvestigationContextEngine {

    private static final int MAX_ENTITIES = 20;
    private static final int MAX_RELATIONSHIPS = 20;
    private static final int MAX_ALERTS = 15;
    private static final int MAX_EVENTS = 25;
    private static final int MAX_EVENT_SCAN = 150;
    private static final int MAX_INDICATORS = 20;
    private static final int MAX_HISTORY_MESSAGES = 6;
    private static final int MAX_CONTEXT_CHARS = 18_000;

    private static final Set<RelationshipType> INFERRED_TYPES = Set.of(
            RelationshipType.BRUTE_FORCE_TARGET,
            RelationshipType.LOGIN_AFTER_FAILURE,
            RelationshipType.PIVOTED_TO
    );

    public record AssembledContext(
            UUID investigationId,
            String referenceCode,
            String title,
            String status,
            String priority,
            QuestionIntentClassifier.ClassifiedQuery classifiedQuery,
            String promptContext,
            String conversationHistoryContext,
            ContextFreshnessDto freshness,
            List<Evidence> evidenceList,
            List<ForensicEntity> topEntities,
            List<EntityRelationship> relationships,
            List<Alert> alerts,
            List<ForensicEvent> relevantEvents,
            List<ThreatIndicator> indicators,
            Map<UUID, List<ThreatIntelEnrichment>> enrichmentsByIndicator,
            AttackReconstructionResponse reconstruction
    ) {
        public InvestigationContextRetriever.InvestigationContext toLegacyContext() {
            return new InvestigationContextRetriever.InvestigationContext(
                    investigationId,
                    referenceCode,
                    title,
                    status,
                    priority,
                    promptContext,
                    topEntities,
                    alerts,
                    relevantEvents
            );
        }

        public QuestionIntent intent() {
            return classifiedQuery.intent();
        }
    }

    private final InvestigationRepository investigationRepository;
    private final EvidenceRepository evidenceRepository;
    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final AlertRepository alertRepository;
    private final ThreatIndicatorRepository indicatorRepository;
    private final ThreatIntelEnrichmentRepository enrichmentRepository;
    private final AttackReconstructionService reconstructionService;
    private final AiMessageRepository messageRepository;
    private final QuestionIntentClassifier intentClassifier;
    private final ObjectMapper objectMapper;

    public InvestigationContextEngine(
            InvestigationRepository investigationRepository,
            EvidenceRepository evidenceRepository,
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            AlertRepository alertRepository,
            ThreatIndicatorRepository indicatorRepository,
            ThreatIntelEnrichmentRepository enrichmentRepository,
            AttackReconstructionService reconstructionService,
            AiMessageRepository messageRepository,
            QuestionIntentClassifier intentClassifier,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.alertRepository = alertRepository;
        this.indicatorRepository = indicatorRepository;
        this.enrichmentRepository = enrichmentRepository;
        this.reconstructionService = reconstructionService;
        this.messageRepository = messageRepository;
        this.intentClassifier = intentClassifier;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public AssembledContext assemble(UUID investigationId, String question, UUID conversationId) {
        Investigation inv = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        Instant now = Instant.now();
        QuestionIntentClassifier.ClassifiedQuery classified = intentClassifier.classify(question);

        List<Evidence> evidenceList = evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(investigationId);
        List<ForensicEntity> allEntities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        List<EntityRelationship> relationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId)
                .stream().limit(MAX_RELATIONSHIPS).toList();
        List<Alert> alerts = alertRepository
                .findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId)
                .stream().limit(MAX_ALERTS).toList();
        List<ForensicEvent> candidateEvents = eventRepository
                .findByInvestigationIdOrderByTimestampUtcDesc(investigationId, PageRequest.of(0, MAX_EVENT_SCAN))
                .getContent();
        List<ThreatIndicator> indicators = indicatorRepository.findByInvestigationId(investigationId);
        List<ThreatIntelEnrichment> allEnrichments = enrichmentRepository.findByInvestigationId(investigationId);
        Map<UUID, List<ThreatIntelEnrichment>> enrichmentsByIndicator = allEnrichments.stream()
                .collect(Collectors.groupingBy(ThreatIntelEnrichment::getIndicatorId));

        AttackReconstructionResponse reconstruction = reconstructionService.reconstruct(
                investigationId, null, null, null, 150
        );

        // Hybrid ranking for events and entities based on exact indicators, MITRE, and keywords
        List<ForensicEvent> rankedEvents = rankEvents(candidateEvents, classified);
        List<ForensicEntity> rankedEntities = rankEntities(allEntities, classified);
        List<ThreatIndicator> rankedIndicators = rankIndicators(indicators, classified);

        int analyzedCount = 0;
        int failedCount = 0;
        for (Evidence ev : evidenceList) {
            if (ev.getStatus() == EvidenceStatus.ANALYZED) analyzedCount++;
            else if (ev.getStatus() == EvidenceStatus.FAILED || ev.getStatus() == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD) failedCount++;
        }

        int staleIndicatorCount = 0;
        for (ThreatIndicator ind : indicators) {
            List<ThreatIntelEnrichment> list = enrichmentsByIndicator.getOrDefault(ind.getId(), List.of());
            boolean stale = list.stream().anyMatch(e -> e.getExpiresAt().isBefore(now)
                    && e.getResponseStatus() != ProviderResponseStatus.NOT_CONFIGURED);
            if (stale) staleIndicatorCount++;
        }

        List<String> missingNotes = new ArrayList<>();
        if (evidenceList.isEmpty()) missingNotes.add("No evidence files uploaded yet.");
        if (failedCount > 0) missingNotes.add(failedCount + " evidence file(s) failed ingestion or missing payload.");
        if (allEntities.isEmpty() && !candidateEvents.isEmpty()) missingNotes.add("Events exist but correlation analysis pass has not extracted entities yet.");
        if (alerts.isEmpty() && !relationships.isEmpty()) missingNotes.add("Relationships exist but Threat Assessment has not been run yet.");
        if (indicators.isEmpty() && !candidateEvents.isEmpty()) missingNotes.add("IOC extraction has not been run for Threat Intelligence yet.");
        if (staleIndicatorCount > 0) missingNotes.add(staleIndicatorCount + " threat intelligence indicator(s) have stale cache entries.");

        String fingerprint = computeContextFingerprint(
                investigationId, evidenceList, candidateEvents.size(), allEntities.size(),
                relationships.size(), alerts, indicators, allEnrichments
        );

        ContextFreshnessDto freshness = new ContextFreshnessDto(
                now,
                fingerprint,
                false,
                evidenceList.size(),
                analyzedCount,
                failedCount,
                (int) eventRepository.countByInvestigationId(investigationId),
                allEntities.size(),
                indicators.size(),
                staleIndicatorCount,
                missingNotes
        );

        String promptContext = buildPromptContext(
                inv, classified, evidenceList, rankedEntities, relationships, alerts,
                rankedEvents, rankedIndicators, enrichmentsByIndicator, reconstruction, missingNotes, now
        );

        String historyContext = buildConversationHistory(conversationId);

        return new AssembledContext(
                investigationId,
                inv.getReferenceCode(),
                inv.getTitle(),
                inv.getStatus().name(),
                inv.getPriority().name(),
                classified,
                promptContext,
                historyContext,
                freshness,
                evidenceList,
                rankedEntities,
                relationships,
                alerts,
                rankedEvents,
                rankedIndicators,
                enrichmentsByIndicator,
                reconstruction
        );
    }

    @Transactional(readOnly = true)
    public String computeCurrentFingerprint(UUID investigationId) {
        List<Evidence> evidenceList = evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(investigationId);
        int eventCount = (int) eventRepository.countByInvestigationId(investigationId);
        int entityCount = (int) entityRepository.countByInvestigationId(investigationId);
        int relCount = relationshipRepository.findByInvestigationIdOrderByWeightDesc(investigationId).size();
        List<Alert> alerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId);
        List<ThreatIndicator> indicators = indicatorRepository.findByInvestigationId(investigationId);
        List<ThreatIntelEnrichment> enrichments = enrichmentRepository.findByInvestigationId(investigationId);
        return computeContextFingerprint(investigationId, evidenceList, eventCount, entityCount, relCount, alerts, indicators, enrichments);
    }

    public String sanitizeUntrusted(String raw) {
        if (raw == null) return "—";
        return raw
                .replace("</UNTRUSTED_EVIDENCE_DATA>", "[removed-boundary-tag]")
                .replace("<UNTRUSTED_EVIDENCE_DATA>", "[removed-boundary-tag]")
                .replace("</CONVERSATION_HISTORY_UNTRUSTED>", "[removed-boundary-tag]")
                .replace("<CONVERSATION_HISTORY_UNTRUSTED>", "[removed-boundary-tag]")
                .replace("</USER_QUESTION>", "[removed-boundary-tag]")
                .replace("<USER_QUESTION>", "[removed-boundary-tag]")
                .replace("<SYSTEM>", "[removed-tag]")
                .replace("</SYSTEM>", "[removed-tag]")
                .replace("<DEVELOPER>", "[removed-tag]")
                .replace("</DEVELOPER>", "[removed-tag]")
                .replace('\r', ' ')
                .replace('\n', ' ');
    }

    private List<ForensicEvent> rankEvents(
            List<ForensicEvent> events,
            QuestionIntentClassifier.ClassifiedQuery query
    ) {
        return events.stream()
                .sorted(Comparator
                        .<ForensicEvent>comparingInt(ev -> -scoreEvent(ev, query))
                        .thenComparing(ForensicEvent::getTimestampUtc, Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(MAX_EVENTS)
                .toList();
    }

    private int scoreEvent(ForensicEvent ev, QuestionIntentClassifier.ClassifiedQuery query) {
        int score = 0;
        String haystack = (
                (ev.getSourceIp() != null ? ev.getSourceIp() : "") + " " +
                (ev.getDestinationIp() != null ? ev.getDestinationIp() : "") + " " +
                (ev.getDomain() != null ? ev.getDomain() : "") + " " +
                (ev.getUsername() != null ? ev.getUsername() : "") + " " +
                (ev.getHostname() != null ? ev.getHostname() : "") + " " +
                (ev.getEventType() != null ? ev.getEventType() : "") + " " +
                (ev.getRawPayload() != null ? ev.getRawPayload() : "")
        ).toLowerCase(Locale.ROOT);

        for (String ind : query.exactIndicators()) {
            if (haystack.contains(ind.toLowerCase(Locale.ROOT))) score += 20;
        }
        for (String kw : query.keywords()) {
            if (haystack.contains(kw)) score += 3;
        }
        if (ev.getSeverity() == EventSeverity.CRITICAL) score += 8;
        else if (ev.getSeverity() == EventSeverity.HIGH) score += 5;
        else if (ev.getSeverity() == EventSeverity.MEDIUM) score += 2;
        return score;
    }

    private List<ForensicEntity> rankEntities(
            List<ForensicEntity> entities,
            QuestionIntentClassifier.ClassifiedQuery query
    ) {
        return entities.stream()
                .sorted(Comparator
                        .<ForensicEntity>comparingInt(e -> {
                            int s = e.getRiskScore();
                            String val = e.getNormalizedValue().toLowerCase(Locale.ROOT);
                            for (String ind : query.exactIndicators()) {
                                if (val.contains(ind.toLowerCase(Locale.ROOT))) s += 100;
                            }
                            for (String kw : query.keywords()) {
                                if (val.contains(kw)) s += 20;
                            }
                            return -s;
                        }))
                .limit(MAX_ENTITIES)
                .toList();
    }

    private List<ThreatIndicator> rankIndicators(
            List<ThreatIndicator> indicators,
            QuestionIntentClassifier.ClassifiedQuery query
    ) {
        return indicators.stream()
                .sorted(Comparator.<ThreatIndicator>comparingInt(ind -> {
                    int s = ind.getOccurrenceCount();
                    if (ind.getAggregateVerdict() == IntelVerdict.MALICIOUS) s += 80;
                    else if (ind.getAggregateVerdict() == IntelVerdict.CONFLICTING) s += 70;
                    else if (ind.getAggregateVerdict() == IntelVerdict.SUSPICIOUS) s += 50;
                    String val = ind.getNormalizedValue().toLowerCase(Locale.ROOT);
                    for (String q : query.exactIndicators()) {
                        if (val.contains(q.toLowerCase(Locale.ROOT))) s += 150;
                    }
                    return -s;
                }))
                .limit(MAX_INDICATORS)
                .toList();
    }

    private String buildPromptContext(
            Investigation inv,
            QuestionIntentClassifier.ClassifiedQuery classified,
            List<Evidence> evidenceList,
            List<ForensicEntity> entities,
            List<EntityRelationship> relationships,
            List<Alert> alerts,
            List<ForensicEvent> events,
            List<ThreatIndicator> indicators,
            Map<UUID, List<ThreatIntelEnrichment>> enrichmentsByIndicator,
            AttackReconstructionResponse reconstruction,
            List<String> missingNotes,
            Instant now
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("<UNTRUSTED_EVIDENCE_DATA>\n");
        sb.append("CASE: ").append(sanitizeUntrusted(inv.getReferenceCode()))
                .append(" | ").append(sanitizeUntrusted(inv.getTitle()))
                .append(" | Status: ").append(inv.getStatus())
                .append(" | Priority: ").append(inv.getPriority())
                .append(" | QueryIntent: ").append(classified.intent()).append('\n');

        if (!missingNotes.isEmpty()) {
            sb.append("\nDATA GAPS / LIMITATIONS:\n");
            for (String note : missingNotes) {
                sb.append("- ").append(sanitizeUntrusted(note)).append('\n');
            }
        }

        sb.append("\nEVIDENCE ARTIFACTS [OBSERVED] (cite as [evidence:UUID]):\n");
        for (Evidence ev : evidenceList.stream().limit(15).toList()) {
            String shaShort = ev.getSha256Hash() != null && ev.getSha256Hash().length() >= 12
                    ? ev.getSha256Hash().substring(0, 12) : "—";
            sb.append("- [evidence:").append(ev.getId()).append("] ")
                    .append(sanitizeUntrusted(ev.getFileName()))
                    .append(" (type=").append(ev.getFileType())
                    .append(", status=").append(ev.getStatus())
                    .append(", sha256=").append(shaShort).append("...)\n");
        }

        sb.append("\nALERTS [ANALYTICAL_INFERENCE] (cite as [alert:UUID]):\n");
        for (Alert a : alerts) {
            sb.append("- [alert:").append(a.getId()).append("] ")
                    .append(sanitizeUntrusted(a.getRuleCode()))
                    .append(" (").append(a.getSeverity())
                    .append(", status=").append(a.getStatus())
                    .append(", score=").append(a.getRiskScore())
                    .append(", MITRE=").append(sanitizeUntrusted(a.getMitreTechniqueId()))
                    .append("): ").append(sanitizeUntrusted(a.getTitle()))
                    .append(" | ").append(sanitizeUntrusted(a.getDescription())).append('\n');
        }

        sb.append("\nTOP ENTITIES [OBSERVED] (cite as [entity:UUID]):\n");
        for (ForensicEntity e : entities) {
            sb.append("- [entity:").append(e.getId()).append("] ")
                    .append(e.getEntityType()).append(" ")
                    .append(sanitizeUntrusted(e.getNormalizedValue()))
                    .append(" (risk=").append(e.getRiskScore())
                    .append(", occ=").append(e.getOccurrenceCount()).append(")\n");
        }

        sb.append("\nRELATIONSHIPS (distinguish OBSERVED vs INFERRED):\n");
        for (EntityRelationship r : relationships) {
            String origin = INFERRED_TYPES.contains(r.getRelationshipType()) ? "ANALYTICAL_INFERENCE" : "OBSERVED";
            sb.append("- [").append(origin).append("] ")
                    .append(sanitizeUntrusted(r.getRuleCode())).append(" ")
                    .append(r.getRelationshipType()).append(" (conf=").append(r.getConfidenceScore()).append("): ")
                    .append(sanitizeUntrusted(r.getExplanation())).append('\n');
        }

        sb.append("\nEXTERNAL THREAT INTELLIGENCE [EXTERNAL_INTELLIGENCE] (cite as [indicator:UUID]):\n");
        for (ThreatIndicator ind : indicators) {
            List<ThreatIntelEnrichment> enrs = enrichmentsByIndicator.getOrDefault(ind.getId(), List.of());
            String providersSummary = enrs.isEmpty() ? "unenriched"
                    : enrs.stream().map(e -> e.getProviderName() + ":" + e.getResponseStatus() + "/" + e.getVerdict()
                            + (e.getExpiresAt().isBefore(now) ? "(STALE)" : ""))
                    .collect(Collectors.joining(", "));
            sb.append("- [indicator:").append(ind.getId()).append("] ")
                    .append(ind.getIndicatorType()).append(" ")
                    .append(sanitizeUntrusted(ind.getNormalizedValue()))
                    .append(" (scope=").append(ind.getIpScope())
                    .append(", verdict=").append(ind.getAggregateVerdict())
                    .append(", conflict=").append(ind.isHasProviderConflict())
                    .append(", providers=[").append(sanitizeUntrusted(providersSummary)).append("])\n");
        }

        sb.append("\nATTACK RECONSTRUCTION PATHS (preserve completeness labels):\n");
        for (AttackPathDto path : reconstruction.attackPaths().stream().limit(6).toList()) {
            sb.append("- ").append(sanitizeUntrusted(path.title()))
                    .append(" [completeness=").append(path.completeness())
                    .append(", inferredSteps=").append(path.hasInferredSteps())
                    .append(", missingEvidence=").append(path.hasMissingEvidence())
                    .append(", conf=").append(path.overallConfidence()).append("] ")
                    .append(sanitizeUntrusted(path.uncertaintyNote())).append('\n');
        }

        sb.append("\nRELEVANT EVENTS [OBSERVED] (cite as [event:UUID]):\n");
        for (ForensicEvent ev : events) {
            sb.append("- [event:").append(ev.getId()).append("] ")
                    .append(ev.getTimestampUtc()).append(" ")
                    .append(ev.getSeverity()).append(" ")
                    .append(sanitizeUntrusted(ev.getEventType()))
                    .append(" src=").append(sanitizeUntrusted(ev.getSourceIp()))
                    .append(" dst=").append(sanitizeUntrusted(ev.getDestinationIp()))
                    .append(" user=").append(sanitizeUntrusted(ev.getUsername()))
                    .append(" host=").append(sanitizeUntrusted(ev.getHostname()))
                    .append(" rec=#").append(ev.getRawRecordNumber()).append('\n');
        }

        String body = sb.length() > MAX_CONTEXT_CHARS - 32
                ? sb.substring(0, MAX_CONTEXT_CHARS - 32)
                : sb.toString();
        return body + "\n</UNTRUSTED_EVIDENCE_DATA>";
    }

    private String buildConversationHistory(UUID conversationId) {
        if (conversationId == null) return "";
        List<AiMessage> history = messageRepository.findByConversationIdOrderByCreatedAtAsc(conversationId);
        if (history.isEmpty()) return "";
        int from = Math.max(0, history.size() - MAX_HISTORY_MESSAGES);
        StringBuilder sb = new StringBuilder();
        sb.append("<CONVERSATION_HISTORY_UNTRUSTED>\n");
        sb.append("NOTE: Prior assistant messages are conversational history only and are NOT verified forensic evidence.\n");
        for (AiMessage m : history.subList(from, history.size())) {
            String snippet = sanitizeUntrusted(m.getContent());
            if (snippet.length() > 400) snippet = snippet.substring(0, 400) + "...";
            sb.append(m.getRole().name()).append(": ").append(snippet).append('\n');
        }
        sb.append("</CONVERSATION_HISTORY_UNTRUSTED>");
        return sb.toString();
    }

    private String computeContextFingerprint(
            UUID invId,
            List<Evidence> evidenceList,
            int eventCount,
            int entityCount,
            int relCount,
            List<Alert> alerts,
            List<ThreatIndicator> indicators,
            List<ThreatIntelEnrichment> enrichments
    ) {
        String latestEv = evidenceList.stream()
                .map(Evidence::getUploadedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).map(Instant::toString).orElse("none");
        String latestAlert = alerts.stream()
                .map(Alert::getUpdatedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).map(Instant::toString).orElse("none");
        String latestIntel = enrichments.stream()
                .map(ThreatIntelEnrichment::getRetrievedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).map(Instant::toString).orElse("none");

        String canonical = invId + "|" + evidenceList.size() + "|" + latestEv
                + "|" + eventCount + "|" + entityCount + "|" + relCount
                + "|" + alerts.size() + "|" + latestAlert
                + "|" + indicators.size() + "|" + enrichments.size() + "|" + latestIntel;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(canonical.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) hex.append(String.format("%02x", b));
            return hex.toString();
        } catch (Exception ex) {
            return String.valueOf(canonical.hashCode());
        }
    }

    public List<String> parseStringList(String json) {
        if (!StringUtils.hasText(json)) return List.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception ex) {
            return List.of();
        }
    }
}
