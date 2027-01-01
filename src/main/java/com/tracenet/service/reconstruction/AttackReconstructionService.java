package com.tracenet.service.reconstruction;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.*;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.entity.EventEntity;
import com.tracenet.domain.entity.EventEntityRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.RelationshipEvidence;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.service.threat.MitreAttackMapper;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Builds a strictly read-only, evidence-backed attack reconstruction model combining
 * entities, observed/inferred relationships, deterministic UTC events, MITRE ATT&CK
 * associations, threat alerts, and original CAS evidence provenance.
 */
@Service
public class AttackReconstructionService {

    public static final int MAX_NODES = 150;
    public static final int DEFAULT_MAX_EVENTS = 300;
    public static final int MAX_EVENTS_LIMIT = 500;
    private static final int MAX_ATTACK_PATHS = 12;
    private static final int MAX_PATH_DEPTH = 5;
    private static final BigDecimal UNCERTAIN_CONFIDENCE_THRESHOLD = new BigDecimal("0.80");

    private static final Set<RelationshipType> INFERRED_TYPES = Set.of(
            RelationshipType.BRUTE_FORCE_TARGET,
            RelationshipType.LOGIN_AFTER_FAILURE,
            RelationshipType.PIVOTED_TO
    );

    private final InvestigationRepository investigationRepository;
    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final RelationshipEvidenceRepository relationshipEvidenceRepository;
    private final ForensicEventRepository eventRepository;
    private final EventEntityRepository eventEntityRepository;
    private final AlertRepository alertRepository;
    private final EvidenceRepository evidenceRepository;
    private final MitreAttackMapper mitreMapper;
    private final ObjectMapper objectMapper;

    public AttackReconstructionService(
            InvestigationRepository investigationRepository,
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            RelationshipEvidenceRepository relationshipEvidenceRepository,
            ForensicEventRepository eventRepository,
            EventEntityRepository eventEntityRepository,
            AlertRepository alertRepository,
            EvidenceRepository evidenceRepository,
            MitreAttackMapper mitreMapper,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.relationshipEvidenceRepository = relationshipEvidenceRepository;
        this.eventRepository = eventRepository;
        this.eventEntityRepository = eventEntityRepository;
        this.alertRepository = alertRepository;
        this.evidenceRepository = evidenceRepository;
        this.mitreMapper = mitreMapper;
        this.objectMapper = objectMapper;
    }

    @Transactional(readOnly = true)
    public AttackReconstructionResponse reconstruct(
            UUID investigationId,
            String mitreTechniqueFilter,
            Instant startUtc,
            Instant endUtc,
            int requestedMaxEvents
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }

        int safeMaxEvents = Math.min(Math.max(requestedMaxEvents, 1), MAX_EVENTS_LIMIT);
        String normalizedMitre = StringUtils.hasText(mitreTechniqueFilter)
                ? mitreTechniqueFilter.trim().toUpperCase(Locale.ROOT)
                : null;

        // 1. Load investigation-scoped core collections (bulk, zero N+1)
        List<ForensicEntity> allEntities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        Map<UUID, ForensicEntity> entityById = allEntities.stream()
                .collect(Collectors.toMap(ForensicEntity::getId, Function.identity()));

        List<EntityRelationship> allRelationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId);

        Map<UUID, List<RelationshipEvidence>> relEvidenceByRelId = new HashMap<>();
        if (!allRelationships.isEmpty()) {
            List<UUID> relIds = allRelationships.stream().map(EntityRelationship::getId).filter(Objects::nonNull).toList();
            if (!relIds.isEmpty()) {
                for (RelationshipEvidence re : relationshipEvidenceRepository.findByRelationshipIdIn(relIds)) {
                    relEvidenceByRelId.computeIfAbsent(re.getRelationshipId(), k -> new ArrayList<>()).add(re);
                }
            }
        }

        List<Alert> activeAlerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId)
                .stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED)
                .toList();

        List<Evidence> allEvidence = evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(investigationId);
        Map<UUID, Evidence> evidenceById = allEvidence.stream()
                .collect(Collectors.toMap(Evidence::getId, Function.identity()));

        // 2. Build full enriched edge list before filtering so MITRE coverage always reflects the whole case
        List<ReconstructionEdgeDto> allEdges = allRelationships.stream()
                .filter(r -> entityById.containsKey(r.getSourceEntityId()) && entityById.containsKey(r.getTargetEntityId()))
                .map(r -> toEdgeDto(r, relEvidenceByRelId.getOrDefault(r.getId(), List.of())))
                .toList();

        // 3. Apply optional time-range + MITRE filters to edges
        List<ReconstructionEdgeDto> filteredEdges = allEdges.stream()
                .filter(e -> normalizedMitre == null || normalizedMitre.equalsIgnoreCase(e.mitreTechniqueId()))
                .filter(e -> matchesTimeRange(e.firstSeenUtc(), e.lastSeenUtc(), startUtc, endUtc))
                .toList();

        // 4. Rank & cap nodes at MAX_NODES (150)
        Set<UUID> candidateNodeIds;
        if (normalizedMitre != null || startUtc != null || endUtc != null) {
            candidateNodeIds = new LinkedHashSet<>();
            for (ReconstructionEdgeDto edge : filteredEdges) {
                candidateNodeIds.add(edge.source());
                candidateNodeIds.add(edge.target());
            }
            for (Alert a : activeAlerts) {
                if (normalizedMitre != null && normalizedMitre.equalsIgnoreCase(a.getMitreTechniqueId())
                        && a.getPrimaryEntityId() != null && entityById.containsKey(a.getPrimaryEntityId())) {
                    candidateNodeIds.add(a.getPrimaryEntityId());
                }
            }
        } else {
            candidateNodeIds = new LinkedHashSet<>(entityById.keySet());
        }

        Map<UUID, Integer> rawDegrees = computeDegrees(filteredEdges);
        List<ForensicEntity> rankedEntities = candidateNodeIds.stream()
                .map(entityById::get)
                .filter(Objects::nonNull)
                .sorted(Comparator.comparingInt((ForensicEntity e) ->
                        e.getRiskScore() * 2 + rawDegrees.getOrDefault(e.getId(), 0) * 5 + e.getOccurrenceCount())
                        .reversed()
                        .thenComparing(ForensicEntity::getNormalizedValue))
                .toList();

        int totalNodes = rankedEntities.size();
        boolean graphPruned = totalNodes > MAX_NODES;
        List<ForensicEntity> keptEntities = graphPruned ? rankedEntities.subList(0, MAX_NODES) : rankedEntities;
        Set<UUID> keptNodeIds = keptEntities.stream().map(ForensicEntity::getId).collect(Collectors.toSet());

        List<ReconstructionEdgeDto> keptEdges = filteredEdges.stream()
                .filter(e -> keptNodeIds.contains(e.source()) && keptNodeIds.contains(e.target()))
                .toList();
        Map<UUID, Integer> finalDegrees = computeDegrees(keptEdges);

        List<ReconstructionNodeDto> nodes = keptEntities.stream()
                .map(e -> new ReconstructionNodeDto(
                        e.getId(),
                        e.getEntityType(),
                        e.getNormalizedValue(),
                        e.getDisplayName(),
                        e.getRiskScore(),
                        e.getOccurrenceCount(),
                        finalDegrees.getOrDefault(e.getId(), 0)
                ))
                .toList();

        // 5. Build reverse map eventId -> edges and eventId -> mitreTechniques
        Map<UUID, List<UUID>> edgeIdsByEventId = new HashMap<>();
        Map<UUID, Set<String>> mitreByEventId = new HashMap<>();
        Set<UUID> mitreMatchedEventIds = new HashSet<>();
        for (ReconstructionEdgeDto edge : allEdges) {
            for (UUID evId : edge.supportingEventIds()) {
                edgeIdsByEventId.computeIfAbsent(evId, k -> new ArrayList<>()).add(edge.id());
                if (edge.mitreTechniqueId() != null) {
                    mitreByEventId.computeIfAbsent(evId, k -> new LinkedHashSet<>()).add(edge.mitreTechniqueId());
                }
                if (normalizedMitre != null && normalizedMitre.equalsIgnoreCase(edge.mitreTechniqueId())) {
                    mitreMatchedEventIds.add(evId);
                }
            }
        }
        Map<UUID, List<UUID>> alertEventIdsByAlertId = new HashMap<>();
        for (Alert a : activeAlerts) {
            List<UUID> evIds = parseUuidArray(a.getSupportingEventIds());
            alertEventIdsByAlertId.put(a.getId(), evIds);
            for (UUID evId : evIds) {
                if (a.getMitreTechniqueId() != null) {
                    mitreByEventId.computeIfAbsent(evId, k -> new LinkedHashSet<>()).add(a.getMitreTechniqueId());
                }
                if (normalizedMitre != null && normalizedMitre.equalsIgnoreCase(a.getMitreTechniqueId())) {
                    mitreMatchedEventIds.add(evId);
                }
            }
        }

        // 6. Query bounded, deterministically sorted UTC events (no full-table load)
        List<ForensicEvent> selectedEvents;
        long totalEvents;
        if (normalizedMitre != null && mitreMatchedEventIds.isEmpty()) {
            selectedEvents = List.of();
            totalEvents = 0;
        } else {
            Specification<ForensicEvent> eventSpec = (root, query, cb) -> {
                List<Predicate> predicates = new ArrayList<>();
                predicates.add(cb.equal(root.get("investigationId"), investigationId));
                if (startUtc != null) {
                    predicates.add(cb.greaterThanOrEqualTo(root.get("timestampUtc"), startUtc));
                }
                if (endUtc != null) {
                    predicates.add(cb.lessThanOrEqualTo(root.get("timestampUtc"), endUtc));
                }
                if (normalizedMitre != null) {
                    predicates.add(root.get("id").in(mitreMatchedEventIds));
                }
                return cb.and(predicates.toArray(new Predicate[0]));
            };
            Sort deterministicSort = Sort.by(
                    Sort.Order.asc("timestampUtc"),
                    Sort.Order.asc("rawRecordNumber"),
                    Sort.Order.asc("id")
            );
            Page<ForensicEvent> eventPage = eventRepository.findAll(
                    eventSpec, PageRequest.of(0, safeMaxEvents, deterministicSort)
            );
            selectedEvents = eventPage.getContent();
            totalEvents = eventPage.getTotalElements();
        }
        boolean eventsTruncated = totalEvents > selectedEvents.size();

        // Bulk load event -> entity links (zero N+1)
        Map<UUID, List<UUID>> entityIdsByEventId = new HashMap<>();
        if (!selectedEvents.isEmpty()) {
            List<UUID> evIds = selectedEvents.stream().map(ForensicEvent::getId).toList();
            for (EventEntity link : eventEntityRepository.findByEventIdIn(evIds)) {
                entityIdsByEventId.computeIfAbsent(link.getEventId(), k -> new ArrayList<>()).add(link.getEntityId());
            }
        }

        List<ReconstructionEventDto> eventDtos = selectedEvents.stream()
                .map(ev -> {
                    Evidence src = evidenceById.get(ev.getEvidenceId());
                    List<UUID> linkedEntities = entityIdsByEventId.getOrDefault(ev.getId(), List.of()).stream()
                            .distinct().toList();
                    List<UUID> linkedEdges = edgeIdsByEventId.getOrDefault(ev.getId(), List.of()).stream()
                            .distinct().toList();
                    List<String> linkedMitre = new ArrayList<>(mitreByEventId.getOrDefault(ev.getId(), Set.of()));
                    return new ReconstructionEventDto(
                            ev.getId(),
                            ev.getEvidenceId(),
                            src != null ? src.getFileName() : "Unknown source",
                            src != null ? src.getSha256Hash() : "",
                            ev.getTimestampUtc(),
                            ev.getRawRecordNumber(),
                            ev.getEventFingerprint(),
                            ev.getEventType(),
                            ev.getCategory(),
                            ev.getSeverity(),
                            ev.getOutcome(),
                            ev.getSourceIp(),
                            ev.getDestinationIp(),
                            ev.getUsername(),
                            ev.getHostname(),
                            ev.getDomain(),
                            ev.getAction(),
                            ev.getParserName(),
                            ev.getRawPayload(),
                            linkedEntities,
                            linkedEdges,
                            linkedMitre
                    );
                })
                .toList();

        // 7. Reconstruct deterministic attack paths over kept edges
        List<AttackPathDto> attackPaths = reconstructAttackPaths(keptEdges, entityById);

        // 8. Build MITRE coverage across full investigation (never hides unselected tactics)
        List<MitreCoverageItem> mitreCoverage = buildMitreCoverage(allEdges, activeAlerts, alertEventIdsByAlertId);

        // 9. Map alerts with related entity & edge IDs
        List<ReconstructionAlertDto> alertDtos = activeAlerts.stream()
                .filter(a -> normalizedMitre == null || normalizedMitre.equalsIgnoreCase(a.getMitreTechniqueId()))
                .map(a -> toAlertDto(a, alertEventIdsByAlertId.getOrDefault(a.getId(), List.of()), keptEdges))
                .toList();

        // 10. Evidence provenance summary
        List<EvidenceSourceDto> evidenceSources = allEvidence.stream()
                .map(ev -> new EvidenceSourceDto(
                        ev.getId(), ev.getFileName(), ev.getFileType(),
                        ev.getSha256Hash(), ev.getSourceAttribution(), ev.getStatus()
                ))
                .toList();

        return new AttackReconstructionResponse(
                investigationId,
                normalizedMitre,
                totalNodes,
                graphPruned,
                totalEvents,
                eventsTruncated,
                nodes,
                keptEdges,
                eventDtos,
                attackPaths,
                mitreCoverage,
                alertDtos,
                evidenceSources
        );
    }

    /**
     * Reconstructs connected directed entity sequences deterministically using bounded DFS.
     * Distinguishes observed vs inferred steps and flags incomplete/uncertain paths explicitly.
     */
    List<AttackPathDto> reconstructAttackPaths(
            List<ReconstructionEdgeDto> edges,
            Map<UUID, ForensicEntity> entityById
    ) {
        if (edges.isEmpty()) {
            return List.of();
        }

        Map<UUID, List<ReconstructionEdgeDto>> outgoing = new HashMap<>();
        Map<UUID, Integer> inDegree = new HashMap<>();
        for (ReconstructionEdgeDto edge : edges) {
            outgoing.computeIfAbsent(edge.source(), k -> new ArrayList<>()).add(edge);
            inDegree.merge(edge.target(), 1, Integer::sum);
            inDegree.putIfAbsent(edge.source(), inDegree.getOrDefault(edge.source(), 0));
        }

        // Order outgoing edges deterministically by earliest timestamp then rule priority/weight
        for (List<ReconstructionEdgeDto> list : outgoing.values()) {
            list.sort(Comparator.comparing(ReconstructionEdgeDto::firstSeenUtc,
                            Comparator.nullsLast(Comparator.naturalOrder()))
                    .thenComparing(Comparator.comparingInt(ReconstructionEdgeDto::weight).reversed())
                    .thenComparing(e -> e.id().toString()));
        }

        // Prefer root nodes (inDegree == 0), falling back to highest-risk sources in cyclic graphs
        List<UUID> roots = outgoing.keySet().stream()
                .filter(id -> inDegree.getOrDefault(id, 0) == 0)
                .sorted(Comparator.comparingInt((UUID id) ->
                        entityById.containsKey(id) ? entityById.get(id).getRiskScore() : 0).reversed()
                        .thenComparing(UUID::toString))
                .toList();
        if (roots.isEmpty()) {
            roots = outgoing.keySet().stream()
                    .sorted(Comparator.comparingInt((UUID id) ->
                            entityById.containsKey(id) ? entityById.get(id).getRiskScore() : 0).reversed()
                            .thenComparing(UUID::toString))
                    .limit(5)
                    .toList();
        }

        List<List<ReconstructionEdgeDto>> rawPaths = new ArrayList<>();
        Set<String> seenSignatures = new HashSet<>();

        for (UUID root : roots) {
            if (rawPaths.size() >= MAX_ATTACK_PATHS * 3) {
                break;
            }
            Set<UUID> visitedNodes = new LinkedHashSet<>();
            visitedNodes.add(root);
            dfsPaths(root, new ArrayList<>(), visitedNodes, outgoing, rawPaths, seenSignatures);
        }

        // Rank paths: longer multi-step causal chains with inferred alerts & higher confidence first
        List<AttackPathDto> built = new ArrayList<>();
        for (List<ReconstructionEdgeDto> seq : rawPaths) {
            built.add(toAttackPathDto(seq, entityById));
        }
        built.sort(Comparator
                .comparingInt((AttackPathDto p) -> p.steps().size()).reversed()
                .thenComparing(p -> p.hasInferredSteps() ? 0 : 1)
                .thenComparing(AttackPathDto::overallConfidence, Comparator.reverseOrder())
                .thenComparing(AttackPathDto::id));

        return built.stream().limit(MAX_ATTACK_PATHS).toList();
    }

    private void dfsPaths(
            UUID current,
            List<ReconstructionEdgeDto> currentEdges,
            Set<UUID> visitedNodes,
            Map<UUID, List<ReconstructionEdgeDto>> outgoing,
            List<List<ReconstructionEdgeDto>> rawPaths,
            Set<String> seenSignatures
    ) {
        if (rawPaths.size() >= MAX_ATTACK_PATHS * 3) {
            return;
        }
        List<ReconstructionEdgeDto> nextEdges = outgoing.getOrDefault(current, List.of()).stream()
                .filter(e -> !visitedNodes.contains(e.target()))
                .toList();

        if (nextEdges.isEmpty() || currentEdges.size() >= MAX_PATH_DEPTH) {
            if (!currentEdges.isEmpty()) {
                String sig = currentEdges.stream().map(e -> e.id().toString()).collect(Collectors.joining(">"));
                if (seenSignatures.add(sig)) {
                    rawPaths.add(new ArrayList<>(currentEdges));
                }
            }
            return;
        }

        for (ReconstructionEdgeDto edge : nextEdges) {
            currentEdges.add(edge);
            visitedNodes.add(edge.target());
            dfsPaths(edge.target(), currentEdges, visitedNodes, outgoing, rawPaths, seenSignatures);
            visitedNodes.remove(edge.target());
            currentEdges.remove(currentEdges.size() - 1);
            if (rawPaths.size() >= MAX_ATTACK_PATHS * 3) {
                return;
            }
        }
    }

    private AttackPathDto toAttackPathDto(
            List<ReconstructionEdgeDto> seq,
            Map<UUID, ForensicEntity> entityById
    ) {
        List<AttackPathStepDto> steps = new ArrayList<>(seq.size());
        Set<UUID> nodeIds = new LinkedHashSet<>();
        List<UUID> edgeIds = new ArrayList<>(seq.size());
        Set<UUID> supportingEvents = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();

        boolean hasInferred = false;
        boolean hasMissingEvidence = false;
        boolean lowConfidence = false;
        boolean chronologicallyOrdered = true;
        Instant prevTs = null;
        BigDecimal confidenceSum = BigDecimal.ZERO;

        for (int i = 0; i < seq.size(); i++) {
            ReconstructionEdgeDto edge = seq.get(i);
            nodeIds.add(edge.source());
            nodeIds.add(edge.target());
            edgeIds.add(edge.id());
            supportingEvents.addAll(edge.supportingEventIds());
            if (edge.mitreTechniqueId() != null) {
                mitreSet.add(edge.mitreTechniqueId());
            }

            boolean inferred = "INFERRED".equals(edge.evidenceOrigin());
            if (inferred) {
                hasInferred = true;
            }
            if (edge.hasMissingEvidence()) {
                hasMissingEvidence = true;
            }
            BigDecimal conf = edge.confidenceScore() != null ? edge.confidenceScore() : BigDecimal.ZERO;
            confidenceSum = confidenceSum.add(conf);
            if (conf.compareTo(UNCERTAIN_CONFIDENCE_THRESHOLD) < 0) {
                lowConfidence = true;
            }

            if (edge.firstSeenUtc() != null) {
                if (prevTs != null && edge.firstSeenUtc().isBefore(prevTs)) {
                    chronologicallyOrdered = false;
                }
                prevTs = edge.firstSeenUtc();
            } else {
                chronologicallyOrdered = false;
            }

            String srcLabel = labelOf(entityById, edge.source());
            String tgtLabel = labelOf(entityById, edge.target());
            String whyIncluded = inferred
                    ? String.format("Included by deterministic correlation rule %s (%s, confidence %.0f%%); analytical inference requiring analyst review.",
                            edge.ruleCode(), edge.relationshipType(), conf.multiply(BigDecimal.valueOf(100)))
                    : String.format("Directly observed via %s link across %d supporting event(s).",
                            edge.relationshipType(), edge.supportingEventCount());

            steps.add(new AttackPathStepDto(
                    i + 1,
                    edge.id(),
                    edge.source(),
                    srcLabel,
                    edge.target(),
                    tgtLabel,
                    edge.relationshipType(),
                    edge.ruleCode(),
                    edge.evidenceOrigin(),
                    conf,
                    edge.hasMissingEvidence(),
                    edge.explanation(),
                    whyIncluded,
                    edge.firstSeenUtc(),
                    edge.lastSeenUtc(),
                    edge.supportingEventCount(),
                    edge.supportingEventIds(),
                    edge.mitreTechniqueId()
            ));
        }

        BigDecimal avgConfidence = confidenceSum.divide(BigDecimal.valueOf(seq.size()), 2, RoundingMode.HALF_UP);
        List<String> notes = new ArrayList<>();
        if (hasMissingEvidence) {
            notes.add("One or more steps lack linked supporting event records.");
        }
        if (!chronologicallyOrdered) {
            notes.add("Timestamps are missing or out of strict causal order across steps.");
        }
        if (lowConfidence) {
            notes.add("Contains relationship confidence below 80%.");
        }
        if (hasInferred) {
            notes.add("Includes rule-inferred correlations — treat as investigative hypothesis, not proven attacker intent.");
        }

        String completeness;
        if (hasMissingEvidence) {
            completeness = "PARTIAL";
        } else if (!chronologicallyOrdered || lowConfidence) {
            completeness = "UNCERTAIN";
        } else {
            completeness = "COMPLETE";
        }

        String firstLabel = labelOf(entityById, seq.get(0).source());
        String lastLabel = labelOf(entityById, seq.get(seq.size() - 1).target());
        String pathId = "path-" + Integer.toHexString(
                seq.stream().map(e -> e.id().toString()).collect(Collectors.joining(">")).hashCode()
        );
        String title = String.format("%s → %s (%d step%s)",
                firstLabel, lastLabel, seq.size(), seq.size() == 1 ? "" : "s");

        return new AttackPathDto(
                pathId,
                title,
                avgConfidence,
                completeness,
                chronologicallyOrdered,
                hasInferred,
                hasMissingEvidence,
                String.join(" ", notes),
                new ArrayList<>(mitreSet),
                new ArrayList<>(nodeIds),
                edgeIds,
                new ArrayList<>(supportingEvents),
                steps
        );
    }

    private List<MitreCoverageItem> buildMitreCoverage(
            List<ReconstructionEdgeDto> allEdges,
            List<Alert> activeAlerts,
            Map<UUID, List<UUID>> alertEventIdsByAlertId
    ) {
        record TechBucket(
                String tactic,
                String techniqueId,
                String techniqueName,
                Set<String> origins,
                Set<UUID> entityIds,
                Set<UUID> edgeIds,
                Set<UUID> eventIds,
                Set<UUID> alertIds,
                List<AlertSeverity> severities
        ) {}

        Map<String, TechBucket> buckets = new LinkedHashMap<>();

        for (ReconstructionEdgeDto edge : allEdges) {
            if (edge.mitreTechniqueId() == null) continue;
            TechBucket b = buckets.computeIfAbsent(edge.mitreTechniqueId(), k -> new TechBucket(
                    edge.mitreTactic() != null ? edge.mitreTactic() : "Unknown",
                    edge.mitreTechniqueId(),
                    edge.mitreTechniqueName() != null ? edge.mitreTechniqueName() : edge.mitreTechniqueId(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new ArrayList<>()
            ));
            b.origins().add(edge.evidenceOrigin());
            b.entityIds().add(edge.source());
            b.entityIds().add(edge.target());
            b.edgeIds().add(edge.id());
            b.eventIds().addAll(edge.supportingEventIds());
        }

        for (Alert a : activeAlerts) {
            if (a.getMitreTechniqueId() == null) continue;
            TechBucket b = buckets.computeIfAbsent(a.getMitreTechniqueId(), k -> new TechBucket(
                    a.getMitreTactic() != null ? a.getMitreTactic() : "Unknown",
                    a.getMitreTechniqueId(),
                    a.getMitreTechniqueName() != null ? a.getMitreTechniqueName() : a.getMitreTechniqueId(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new LinkedHashSet<>(),
                    new ArrayList<>()
            ));
            b.origins().add("INFERRED");
            if (a.getPrimaryEntityId() != null) b.entityIds().add(a.getPrimaryEntityId());
            b.alertIds().add(a.getId());
            b.eventIds().addAll(alertEventIdsByAlertId.getOrDefault(a.getId(), List.of()));
            b.severities().add(a.getSeverity());
        }

        return buckets.values().stream()
                .map(b -> {
                    String assoc = b.origins().size() > 1
                            ? "MIXED"
                            : b.origins().stream().findFirst().orElse("INFERRED");
                    AlertSeverity maxSev = b.severities().stream()
                            .max(Comparator.comparingInt(Enum::ordinal))
                            .orElse(AlertSeverity.LOW);
                    return new MitreCoverageItem(
                            b.tactic(),
                            b.techniqueId(),
                            b.techniqueName(),
                            assoc,
                            b.edgeIds().size(),
                            b.eventIds().size(),
                            b.alertIds().size(),
                            new ArrayList<>(b.entityIds()),
                            new ArrayList<>(b.edgeIds()),
                            new ArrayList<>(b.eventIds()),
                            new ArrayList<>(b.alertIds()),
                            maxSev
                    );
                })
                .sorted(Comparator.comparingInt(MitreCoverageItem::alertCount).reversed()
                        .thenComparing(Comparator.comparingInt(MitreCoverageItem::edgeCount).reversed())
                        .thenComparing(MitreCoverageItem::techniqueId))
                .toList();
    }

    private ReconstructionAlertDto toAlertDto(
            Alert alert,
            List<UUID> supportingEventIds,
            List<ReconstructionEdgeDto> edges
    ) {
        Set<UUID> eventSet = new HashSet<>(supportingEventIds);
        Set<UUID> relatedEntities = new LinkedHashSet<>();
        Set<UUID> relatedEdges = new LinkedHashSet<>();
        if (alert.getPrimaryEntityId() != null) {
            relatedEntities.add(alert.getPrimaryEntityId());
        }
        for (ReconstructionEdgeDto edge : edges) {
            boolean matchesRule = alert.getRuleCode() != null && alert.getRuleCode().equalsIgnoreCase(edge.ruleCode());
            boolean matchesPrimary = alert.getPrimaryEntityId() != null
                    && (alert.getPrimaryEntityId().equals(edge.source()) || alert.getPrimaryEntityId().equals(edge.target()));
            boolean overlapsEvent = edge.supportingEventIds().stream().anyMatch(eventSet::contains);
            if ((matchesRule && matchesPrimary) || overlapsEvent) {
                relatedEdges.add(edge.id());
                relatedEntities.add(edge.source());
                relatedEntities.add(edge.target());
            }
        }
        return new ReconstructionAlertDto(
                alert.getId(),
                alert.getTitle(),
                alert.getRuleCode(),
                alert.getSeverity(),
                alert.getStatus(),
                alert.getRiskScore(),
                alert.getMitreTechniqueId(),
                alert.getPrimaryEntityId(),
                supportingEventIds,
                new ArrayList<>(relatedEntities),
                new ArrayList<>(relatedEdges)
        );
    }

    private ReconstructionEdgeDto toEdgeDto(EntityRelationship r, List<RelationshipEvidence> links) {
        String origin = INFERRED_TYPES.contains(r.getRelationshipType()) ? "INFERRED" : "OBSERVED";
        MitreAttackMapper.MitreTechnique mitre = r.getRuleCode() != null
                ? mitreMapper.mapRule(r.getRuleCode())
                : null;
        List<UUID> evIds = links.stream().map(RelationshipEvidence::getEventId).filter(Objects::nonNull).distinct().toList();
        List<UUID> evidenceIds = links.stream().map(RelationshipEvidence::getEvidenceId).filter(Objects::nonNull).distinct().toList();
        return new ReconstructionEdgeDto(
                r.getId(),
                r.getSourceEntityId(),
                r.getTargetEntityId(),
                r.getRelationshipType(),
                r.getRuleCode(),
                origin,
                r.getConfidenceScore(),
                r.getWeight(),
                r.getSupportingEventCount(),
                evIds.isEmpty(),
                r.getExplanation(),
                r.getFirstSeenUtc(),
                r.getLastSeenUtc(),
                mitre != null ? mitre.tactic() : null,
                mitre != null ? mitre.techniqueId() : null,
                mitre != null ? mitre.techniqueName() : null,
                evIds,
                evidenceIds
        );
    }

    private boolean matchesTimeRange(Instant first, Instant last, Instant startUtc, Instant endUtc) {
        if (startUtc == null && endUtc == null) {
            return true;
        }
        if (first == null && last == null) {
            return false;
        }
        Instant effectiveStart = first != null ? first : last;
        Instant effectiveEnd = last != null ? last : first;
        if (startUtc != null && effectiveEnd.isBefore(startUtc)) {
            return false;
        }
        if (endUtc != null && effectiveStart.isAfter(endUtc)) {
            return false;
        }
        return true;
    }

    private Map<UUID, Integer> computeDegrees(List<ReconstructionEdgeDto> edges) {
        Map<UUID, Integer> map = new HashMap<>();
        for (ReconstructionEdgeDto e : edges) {
            map.merge(e.source(), 1, Integer::sum);
            map.merge(e.target(), 1, Integer::sum);
        }
        return map;
    }

    private String labelOf(Map<UUID, ForensicEntity> entityById, UUID id) {
        ForensicEntity e = entityById.get(id);
        return e != null ? e.getDisplayName() : id.toString().substring(0, 8);
    }

    private List<UUID> parseUuidArray(String rawJson) {
        if (!StringUtils.hasText(rawJson)) {
            return List.of();
        }
        try {
            JsonNode arr = objectMapper.readTree(rawJson);
            if (arr == null || !arr.isArray()) {
                return List.of();
            }
            List<UUID> out = new ArrayList<>();
            for (JsonNode item : arr) {
                if (item.isTextual()) {
                    try {
                        out.add(UUID.fromString(item.asText()));
                    } catch (IllegalArgumentException ignored) {
                        // skip malformed UUID
                    }
                }
            }
            return out;
        } catch (JsonProcessingException ignored) {
            return List.of();
        }
    }
}
