package com.tracenet.service.graph;

import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.graph.dto.GraphEdgeDto;
import com.tracenet.api.graph.dto.GraphNodeDto;
import com.tracenet.api.graph.dto.GraphResponse;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.RelationshipEvidence;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import com.tracenet.domain.relationship.RelationshipType;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class GraphBuilderService {

    public static final int MAX_NODES = 150;

    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final RelationshipEvidenceRepository relationshipEvidenceRepository;
    private final ForensicEventRepository eventRepository;

    public GraphBuilderService(
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            RelationshipEvidenceRepository relationshipEvidenceRepository,
            ForensicEventRepository eventRepository
    ) {
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.relationshipEvidenceRepository = relationshipEvidenceRepository;
        this.eventRepository = eventRepository;
    }

    @Transactional(readOnly = true)
    public GraphResponse buildGraph(
            UUID investigationId,
            Set<EntityType> entityTypes,
            Set<RelationshipType> relationshipTypes,
            BigDecimal minConfidence,
            Set<String> ruleCodes
    ) {
        return buildGraph(investigationId, entityTypes, relationshipTypes, minConfidence, ruleCodes, null);
    }

    @Transactional(readOnly = true)
    public GraphResponse buildGraph(
            UUID investigationId,
            Set<EntityType> entityTypes,
            Set<RelationshipType> relationshipTypes,
            BigDecimal minConfidence,
            Set<String> ruleCodes,
            Integer minWeight
    ) {
        List<ForensicEntity> allEntities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        List<EntityRelationship> allRelationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId);

        Set<String> normalizedRules = ruleCodes == null || ruleCodes.isEmpty()
                ? Set.of()
                : ruleCodes.stream()
                        .filter(Objects::nonNull)
                        .map(s -> s.trim().toUpperCase(Locale.ROOT))
                        .collect(Collectors.toSet());

        boolean hasEdgeFilter = (relationshipTypes != null && !relationshipTypes.isEmpty())
                || minConfidence != null
                || !normalizedRules.isEmpty()
                || (minWeight != null && minWeight > 0);

        // Filter entities by entityTypes if provided
        List<ForensicEntity> filteredEntities = entityTypes == null || entityTypes.isEmpty()
                ? allEntities
                : allEntities.stream().filter(e -> entityTypes.contains(e.getEntityType())).toList();

        Set<UUID> allowedEntityIds = filteredEntities.stream()
                .map(ForensicEntity::getId)
                .collect(Collectors.toSet());

        // Filter edges by type, confidence, weight, ruleCode, and endpoint visibility
        List<EntityRelationship> filteredEdges = allRelationships.stream()
                .filter(r -> allowedEntityIds.contains(r.getSourceEntityId())
                        && allowedEntityIds.contains(r.getTargetEntityId()))
                .filter(r -> relationshipTypes == null || relationshipTypes.isEmpty()
                        || relationshipTypes.contains(r.getRelationshipType()))
                .filter(r -> minConfidence == null
                        || (r.getConfidenceScore() != null && r.getConfidenceScore().compareTo(minConfidence) >= 0))
                .filter(r -> minWeight == null || minWeight <= 0 || r.getWeight() >= minWeight)
                .filter(r -> normalizedRules.isEmpty()
                        || (r.getRuleCode() != null && normalizedRules.contains(r.getRuleCode().toUpperCase(Locale.ROOT))))
                .toList();

        // When edge filters are active, hide disconnected nodes so pruning & layout focus on matching subgraphs
        if (hasEdgeFilter) {
            Set<UUID> connectedIds = new HashSet<>();
            for (EntityRelationship edge : filteredEdges) {
                connectedIds.add(edge.getSourceEntityId());
                connectedIds.add(edge.getTargetEntityId());
            }
            filteredEntities = filteredEntities.stream()
                    .filter(e -> connectedIds.contains(e.getId()))
                    .toList();
        }

        // Compute degree centrality over the filtered subgraph
        Map<UUID, Integer> degreeMap = computeDegrees(filteredEdges);

        int totalNodes = filteredEntities.size();
        int totalEdges = filteredEdges.size();

        // Sort nodes by composite centrality/risk score for deterministic top-150 pruning
        List<ForensicEntity> ranked = new ArrayList<>(filteredEntities);
        ranked.sort(Comparator.comparingInt((ForensicEntity e) ->
                e.getRiskScore() * 2 + degreeMap.getOrDefault(e.getId(), 0) * 5 + e.getOccurrenceCount())
                .reversed()
                .thenComparing(ForensicEntity::getNormalizedValue));

        boolean pruned = ranked.size() > MAX_NODES;
        List<ForensicEntity> keptEntities = pruned ? ranked.subList(0, MAX_NODES) : ranked;
        Set<UUID> keptIds = keptEntities.stream().map(ForensicEntity::getId).collect(Collectors.toSet());

        List<EntityRelationship> keptEdges = pruned
                ? filteredEdges.stream()
                        .filter(r -> keptIds.contains(r.getSourceEntityId()) && keptIds.contains(r.getTargetEntityId()))
                        .toList()
                : filteredEdges;

        Map<UUID, Integer> finalDegrees = computeDegrees(keptEdges);
        int maxDegree = finalDegrees.values().stream().mapToInt(Integer::intValue).max().orElse(0);

        List<GraphNodeDto> nodes = keptEntities.stream()
                .map(e -> {
                    int deg = finalDegrees.getOrDefault(e.getId(), 0);
                    boolean isCentral = maxDegree > 0 && deg == maxDegree;
                    return toNodeDto(e, deg, isCentral);
                })
                .toList();

        List<GraphEdgeDto> edges = keptEdges.stream().map(this::toEdgeDto).toList();

        Map<String, Object> appliedFilters = new LinkedHashMap<>();
        if (entityTypes != null && !entityTypes.isEmpty()) appliedFilters.put("entityTypes", entityTypes);
        if (relationshipTypes != null && !relationshipTypes.isEmpty()) appliedFilters.put("relationshipTypes", relationshipTypes);
        if (minConfidence != null) appliedFilters.put("minConfidence", minConfidence);
        if (minWeight != null && minWeight > 0) appliedFilters.put("minWeight", minWeight);
        if (!normalizedRules.isEmpty()) appliedFilters.put("ruleCodes", normalizedRules);

        return new GraphResponse(nodes, edges, totalNodes, totalEdges, pruned, appliedFilters);
    }

    @Transactional(readOnly = true)
    public GraphResponse expandNode(UUID investigationId, UUID entityId) {
        ForensicEntity center = entityRepository.findByIdAndInvestigationId(entityId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Entity not found in investigation: " + entityId));

        List<EntityRelationship> incidentEdges = relationshipRepository
                .findByInvestigationIdAndEntityId(investigationId, entityId);

        Set<UUID> nodeIds = new LinkedHashSet<>();
        nodeIds.add(center.getId());
        for (EntityRelationship rel : incidentEdges) {
            nodeIds.add(rel.getSourceEntityId());
            nodeIds.add(rel.getTargetEntityId());
        }

        List<ForensicEntity> entities = entityRepository.findAllById(nodeIds).stream()
                .filter(e -> investigationId.equals(e.getInvestigationId()))
                .toList();

        Map<UUID, Integer> degreeMap = computeDegrees(incidentEdges);
        List<GraphNodeDto> nodes = entities.stream()
                .map(e -> toNodeDto(e, degreeMap.getOrDefault(e.getId(), 0), e.getId().equals(entityId)))
                .toList();
        List<GraphEdgeDto> edges = incidentEdges.stream().map(this::toEdgeDto).toList();

        return new GraphResponse(
                nodes,
                edges,
                nodes.size(),
                edges.size(),
                false,
                Map.of("expandedEntityId", entityId.toString())
        );
    }

    @Transactional(readOnly = true)
    public List<ForensicEventResponse> getEdgeEvidence(UUID investigationId, UUID relationshipId) {
        relationshipRepository.findByIdAndInvestigationId(relationshipId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Relationship not found in investigation: " + relationshipId));

        List<RelationshipEvidence> links = relationshipEvidenceRepository.findByRelationshipId(relationshipId);
        if (links.isEmpty()) {
            return List.of();
        }

        Set<UUID> eventIds = links.stream()
                .map(RelationshipEvidence::getEventId)
                .filter(Objects::nonNull)
                .collect(Collectors.toCollection(LinkedHashSet::new));

        if (eventIds.isEmpty()) {
            return List.of();
        }

        return eventRepository.findAllById(eventIds).stream()
                .filter(ev -> investigationId.equals(ev.getInvestigationId()))
                .sorted(Comparator.comparing(ForensicEvent::getTimestampUtc, Comparator.nullsLast(Comparator.naturalOrder()))
                        .thenComparingLong(ForensicEvent::getRawRecordNumber)
                        .thenComparing(ForensicEvent::getId, Comparator.nullsLast(Comparator.naturalOrder())))
                .map(this::toEventResponse)
                .toList();
    }

    private Map<UUID, Integer> computeDegrees(List<EntityRelationship> edges) {
        Map<UUID, Integer> degrees = new HashMap<>();
        for (EntityRelationship r : edges) {
            degrees.merge(r.getSourceEntityId(), 1, Integer::sum);
            degrees.merge(r.getTargetEntityId(), 1, Integer::sum);
        }
        return degrees;
    }

    private GraphNodeDto toNodeDto(ForensicEntity e, int degree, boolean isCentral) {
        return new GraphNodeDto(
                e.getId(),
                e.getEntityType(),
                e.getNormalizedValue(),
                e.getDisplayName(),
                e.getRiskScore(),
                e.getOccurrenceCount(),
                degree,
                isCentral,
                e.getMetadata()
        );
    }

    private GraphEdgeDto toEdgeDto(EntityRelationship r) {
        return new GraphEdgeDto(
                r.getId(),
                r.getSourceEntityId(),
                r.getTargetEntityId(),
                r.getRelationshipType(),
                r.getRuleCode(),
                r.getConfidenceScore(),
                r.getWeight(),
                r.getSupportingEventCount(),
                r.getExplanation(),
                r.getFirstSeenUtc(),
                r.getLastSeenUtc()
        );
    }

    private ForensicEventResponse toEventResponse(ForensicEvent ev) {
        return new ForensicEventResponse(
                ev.getId(),
                ev.getEvidenceId(),
                ev.getTimestampUtc(),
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
                ev.getRawRecordNumber(),
                ev.getEventFingerprint(),
                ev.getRawPayload(),
                ev.getParsedAttributes()
        );
    }
}
