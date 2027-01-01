package com.tracenet.service.analysis;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.entity.dto.AnalysisSummaryResponse;
import com.tracenet.api.entity.dto.EntityResponse;
import com.tracenet.api.entity.dto.ObservationGroupResponse;
import com.tracenet.api.entity.dto.RelationshipResponse;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.*;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.EventObservationGroup;
import com.tracenet.domain.relationship.RelationshipType;
import com.tracenet.service.analysis.DeterministicCorrelationEngine.EntityKey;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class AnalysisService {

    private final InvestigationRepository investigationRepository;
    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final EventEntityRepository eventEntityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final EntityExtractor entityExtractor;
    private final EventObservationGroupService observationGroupService;
    private final DeterministicCorrelationEngine correlationEngine;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public AnalysisService(
            InvestigationRepository investigationRepository,
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            EventEntityRepository eventEntityRepository,
            EntityRelationshipRepository relationshipRepository,
            EntityExtractor entityExtractor,
            EventObservationGroupService observationGroupService,
            DeterministicCorrelationEngine correlationEngine,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.eventEntityRepository = eventEntityRepository;
        this.relationshipRepository = relationshipRepository;
        this.entityExtractor = entityExtractor;
        this.observationGroupService = observationGroupService;
        this.correlationEngine = correlationEngine;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public AnalysisSummaryResponse runAnalysisPass(
            UUID investigationId,
            UUID actorUserId,
            String ipAddress,
            String userAgent
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }

        List<ForensicEvent> events = eventRepository.findByInvestigationIdOrderByTimestampUtcAsc(investigationId);

        Map<EntityKey, ForensicEntity> entityIndex = new LinkedHashMap<>();
        Map<UUID, ForensicEntity> entityById = new HashMap<>();
        for (ForensicEntity existing : entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId)) {
            entityIndex.put(new EntityKey(existing.getEntityType(), existing.getNormalizedValue()), existing);
            entityById.put(existing.getId(), existing);
        }

        // Preload existing event-entity links in a single query to eliminate N+1 existence checks
        record LinkKey(UUID eventId, UUID entityId, EventEntityRole role) {}
        Set<LinkKey> existingLinks = new HashSet<>();
        if (!events.isEmpty()) {
            List<UUID> eventIds = events.stream().map(ForensicEvent::getId).filter(Objects::nonNull).toList();
            if (!eventIds.isEmpty()) {
                for (EventEntity link : eventEntityRepository.findByEventIdIn(eventIds)) {
                    existingLinks.add(new LinkKey(link.getEventId(), link.getEntityId(), link.getRoleInEvent()));
                }
            }
        }

        Map<UUID, Set<UUID>> entitySeenEventIds = new HashMap<>();
        List<EventEntity> newLinks = new ArrayList<>();
        Set<UUID> modifiedEntityIds = new HashSet<>();

        for (ForensicEvent event : events) {
            List<EntityExtractor.ExtractedEntity> extractedList = entityExtractor.extract(event);
            for (EntityExtractor.ExtractedEntity extracted : extractedList) {
                EntityKey key = new EntityKey(extracted.entityType(), extracted.normalizedValue());
                ForensicEntity entity = entityIndex.get(key);
                Instant seenAt = event.getTimestampUtc();

                if (entity == null) {
                    entity = new ForensicEntity(
                            investigationId,
                            extracted.entityType(),
                            extracted.normalizedValue(),
                            extracted.displayName(),
                            seenAt
                    );
                    entity = entityRepository.save(entity);
                    entityIndex.put(key, entity);
                    entityById.put(entity.getId(), entity);
                } else if (seenAt != null) {
                    if (entity.getFirstSeenUtc() == null || seenAt.isBefore(entity.getFirstSeenUtc())) {
                        entity.setFirstSeenUtc(seenAt);
                        modifiedEntityIds.add(entity.getId());
                    }
                    if (entity.getLastSeenUtc() == null || seenAt.isAfter(entity.getLastSeenUtc())) {
                        entity.setLastSeenUtc(seenAt);
                        modifiedEntityIds.add(entity.getId());
                    }
                }

                entitySeenEventIds.computeIfAbsent(entity.getId(), k -> new HashSet<>()).add(event.getId());

                LinkKey linkKey = new LinkKey(event.getId(), entity.getId(), extracted.role());
                if (existingLinks.add(linkKey)) {
                    newLinks.add(new EventEntity(event.getId(), entity.getId(), extracted.role()));
                }
            }
        }

        if (!newLinks.isEmpty()) {
            eventEntityRepository.saveAll(newLinks);
        }
        int linksCreated = newLinks.size();

        List<ForensicEntity> dirtyEntities = new ArrayList<>();
        for (Map.Entry<UUID, Set<UUID>> entry : entitySeenEventIds.entrySet()) {
            ForensicEntity entity = entityById.get(entry.getKey());
            if (entity == null) {
                continue;
            }
            int updatedCount = Math.max(1, entry.getValue().size());
            if (entity.getOccurrenceCount() != updatedCount || modifiedEntityIds.contains(entity.getId())) {
                entity.setOccurrenceCount(updatedCount);
                dirtyEntities.add(entity);
            }
        }
        if (!dirtyEntities.isEmpty()) {
            entityRepository.saveAll(dirtyEntities);
        }

        int observationGroups = observationGroupService.buildGroups(investigationId, events);
        int relationshipsCorrelated = correlationEngine.correlate(investigationId, events, entityIndex);

        Instant completedAt = Instant.now();
        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("eventsAnalyzed", events.size());
        auditDetails.put("entitiesUpserted", entityIndex.size());
        auditDetails.put("eventEntityLinksCreated", linksCreated);
        auditDetails.put("observationGroupsCreated", observationGroups);
        auditDetails.put("relationshipsCorrelated", relationshipsCorrelated);
        writeAuditLog(actorUserId, investigationId, "ANALYSIS_PASS_COMPLETED", "INVESTIGATION",
                investigationId.toString(), ipAddress, userAgent, auditDetails);

        return new AnalysisSummaryResponse(
                investigationId,
                events.size(),
                entityIndex.size(),
                linksCreated,
                observationGroups,
                relationshipsCorrelated,
                completedAt
        );
    }

    @Transactional(readOnly = true)
    public PagedResponse<EntityResponse> listEntities(
            UUID investigationId,
            EntityType entityType,
            String search,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(
                safePage, safeSize,
                Sort.by(Sort.Direction.DESC, "occurrenceCount", "riskScore")
        );

        Specification<ForensicEntity> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (entityType != null) {
                predicates.add(cb.equal(root.get("entityType"), entityType));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("normalizedValue")), pattern),
                        cb.like(cb.lower(root.get("displayName")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<ForensicEntity> result = entityRepository.findAll(spec, pageable);
        List<EntityResponse> items = result.getContent().stream()
                .map(e -> toEntityResponse(e, null))
                .toList();

        return new PagedResponse<>(
                items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(),
                result.isFirst(), result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public EntityResponse getEntity(UUID investigationId, UUID entityId) {
        ForensicEntity entity = entityRepository.findByIdAndInvestigationId(entityId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Entity not found: " + entityId));

        List<EntityRelationship> rels = relationshipRepository
                .findBySourceEntityIdOrTargetEntityId(entityId, entityId);
        List<RelationshipResponse> relResponses = mapRelationshipsWithLabels(rels);
        return toEntityResponse(entity, relResponses);
    }

    @Transactional(readOnly = true)
    public PagedResponse<RelationshipResponse> listRelationships(
            UUID investigationId,
            RelationshipType relationshipType,
            String ruleCode,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "weight"));

        Specification<EntityRelationship> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (relationshipType != null) {
                predicates.add(cb.equal(root.get("relationshipType"), relationshipType));
            }
            if (StringUtils.hasText(ruleCode)) {
                predicates.add(cb.equal(cb.upper(root.get("ruleCode")), ruleCode.trim().toUpperCase(Locale.ROOT)));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<EntityRelationship> result = relationshipRepository.findAll(spec, pageable);
        List<RelationshipResponse> items = mapRelationshipsWithLabels(result.getContent());

        return new PagedResponse<>(
                items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(),
                result.isFirst(), result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public List<ObservationGroupResponse> listObservationGroups(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        List<EventObservationGroup> groups = observationGroupService.findByInvestigationId(investigationId);
        if (groups.isEmpty()) {
            return List.of();
        }
        Set<UUID> eventIds = new HashSet<>();
        for (EventObservationGroup g : groups) {
            eventIds.add(g.getCanonicalEventId());
            eventIds.add(g.getObservationEventId());
        }
        Map<UUID, ForensicEvent> eventsById = eventRepository.findAllById(eventIds).stream()
                .collect(Collectors.toMap(ForensicEvent::getId, Function.identity()));

        return groups.stream()
                .sorted(Comparator.comparing(EventObservationGroup::getCreatedAt).reversed())
                .map(g -> {
                    ForensicEvent canonical = eventsById.get(g.getCanonicalEventId());
                    ForensicEvent observed = eventsById.get(g.getObservationEventId());
                    return new ObservationGroupResponse(
                            g.getId(),
                            g.getGroupId(),
                            g.getCanonicalEventId(),
                            canonical != null ? canonical.getEvidenceId() : null,
                            canonical != null ? canonical.getEventType() : "UNKNOWN",
                            canonical != null ? canonical.getSourceIp() : null,
                            canonical != null ? canonical.getDestinationIp() : null,
                            canonical != null ? canonical.getHostname() : null,
                            canonical != null ? canonical.getTimestampUtc() : null,
                            g.getObservationEventId(),
                            observed != null ? observed.getEvidenceId() : null,
                            observed != null ? observed.getTimestampUtc() : null,
                            g.getMatchConfidence(),
                            g.getCreatedAt()
                    );
                })
                .toList();
    }

    private List<RelationshipResponse> mapRelationshipsWithLabels(List<EntityRelationship> rels) {
        if (rels.isEmpty()) {
            return List.of();
        }
        Set<UUID> entityIds = new HashSet<>();
        for (EntityRelationship r : rels) {
            entityIds.add(r.getSourceEntityId());
            entityIds.add(r.getTargetEntityId());
        }
        Map<UUID, ForensicEntity> entitiesById = entityRepository.findAllById(entityIds).stream()
                .collect(Collectors.toMap(ForensicEntity::getId, Function.identity()));

        return rels.stream()
                .map(r -> {
                    ForensicEntity src = entitiesById.get(r.getSourceEntityId());
                    ForensicEntity tgt = entitiesById.get(r.getTargetEntityId());
                    return new RelationshipResponse(
                            r.getId(),
                            r.getInvestigationId(),
                            r.getSourceEntityId(),
                            src != null ? src.getDisplayName() : r.getSourceEntityId().toString(),
                            r.getTargetEntityId(),
                            tgt != null ? tgt.getDisplayName() : r.getTargetEntityId().toString(),
                            r.getRelationshipType(),
                            r.getRuleCode(),
                            r.getConfidenceScore(),
                            r.getWeight(),
                            r.getSupportingEventCount(),
                            r.getExplanation(),
                            r.getFirstSeenUtc(),
                            r.getLastSeenUtc()
                    );
                })
                .toList();
    }

    private EntityResponse toEntityResponse(ForensicEntity e, List<RelationshipResponse> relationships) {
        return new EntityResponse(
                e.getId(),
                e.getInvestigationId(),
                e.getEntityType(),
                e.getNormalizedValue(),
                e.getDisplayName(),
                e.getRiskScore(),
                e.getConfidenceScore(),
                e.getFirstSeenUtc(),
                e.getLastSeenUtc(),
                e.getOccurrenceCount(),
                e.getMetadata(),
                relationships
        );
    }

    private void writeAuditLog(
            UUID userId,
            UUID investigationId,
            String action,
            String resourceType,
            String resourceId,
            String ipAddress,
            String userAgent,
            Map<String, Object> details
    ) {
        String json;
        try {
            json = objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
        auditLogRepository.save(new AuditLog(
                userId, investigationId, action, resourceType, resourceId, ipAddress, userAgent, json
        ));
    }
}
