package com.tracenet.service.graph;

import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.graph.dto.GraphNodeDto;
import com.tracenet.api.graph.dto.GraphResponse;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.RelationshipEvidence;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import com.tracenet.domain.relationship.RelationshipType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GraphBuilderServiceTest {

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    @Mock
    private RelationshipEvidenceRepository relationshipEvidenceRepository;

    @Mock
    private ForensicEventRepository eventRepository;

    private GraphBuilderService service;
    private UUID invId;

    @BeforeEach
    void setUp() {
        service = new GraphBuilderService(
                entityRepository, relationshipRepository, relationshipEvidenceRepository, eventRepository
        );
        invId = UUID.randomUUID();
    }

    @Test
    @DisplayName("Should compute node degrees, mark central node, and isolate connected nodes when edge filters apply")
    void shouldComputeDegreesAndApplyFilters() {
        ForensicEntity ip1 = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 80, 10);
        ForensicEntity user1 = makeEntity(EntityType.USER_ACCOUNT, "alice", 30, 5);
        ForensicEntity dom1 = makeEntity(EntityType.DOMAIN, "c2.test", 60, 4);

        EntityRelationship r1 = makeRel(ip1, user1, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90", 5);
        EntityRelationship r2 = makeRel(ip1, dom1, RelationshipType.QUERIED_DOMAIN, "R-NET-001", "0.70", 2);

        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(ip1, user1, dom1));
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(r1, r2));

        GraphResponse full = service.buildGraph(invId, null, null, null, null);
        assertThat(full.pruned()).isFalse();
        assertThat(full.nodes()).hasSize(3);
        assertThat(full.edges()).hasSize(2);
        GraphNodeDto central = full.nodes().stream().filter(n -> n.id().equals(ip1.getId())).findFirst().orElseThrow();
        assertThat(central.degree()).isEqualTo(2);
        assertThat(central.isCentral()).isTrue();

        // When edge filter is active, disconnected dom1 must be excluded
        GraphResponse filtered = service.buildGraph(invId, null, null, new BigDecimal("0.85"), Set.of("R-AUTH-001"));
        assertThat(filtered.edges()).hasSize(1);
        assertThat(filtered.edges().get(0).ruleCode()).isEqualTo("R-AUTH-001");
        assertThat(filtered.nodes()).extracting(GraphNodeDto::id)
                .containsExactlyInAnyOrder(ip1.getId(), user1.getId());
    }

    @Test
    @DisplayName("Should filter edges by minWeight and record applied filter")
    void shouldFilterByMinWeight() {
        ForensicEntity ip1 = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 80, 10);
        ForensicEntity user1 = makeEntity(EntityType.USER_ACCOUNT, "alice", 30, 5);
        ForensicEntity host1 = makeEntity(EntityType.HOSTNAME, "bastion-01", 40, 3);

        EntityRelationship strong = makeRel(ip1, user1, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90", 6);
        EntityRelationship weak = makeRel(ip1, host1, RelationshipType.COMMUNICATED_WITH, "R-NET-001", "0.90", 1);

        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(ip1, user1, host1));
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(strong, weak));

        GraphResponse filtered = service.buildGraph(invId, null, null, null, null, 4);
        assertThat(filtered.edges()).hasSize(1);
        assertThat(filtered.edges().get(0).id()).isEqualTo(strong.getId());
        assertThat(filtered.nodes()).hasSize(2);
        assertThat(filtered.appliedFilters()).containsEntry("minWeight", 4);
    }

    @Test
    @DisplayName("Should prune graphs exceeding 150 nodes and preserve top-ranked nodes")
    void shouldPruneOver150Nodes() {
        List<ForensicEntity> entities = new ArrayList<>();
        for (int i = 0; i < 165; i++) {
            entities.add(makeEntity(EntityType.IP_ADDRESS, "10.0.0." + i, i % 100, 1));
        }
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(entities);
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of());

        GraphResponse graph = service.buildGraph(invId, null, null, null, null);

        assertThat(graph.pruned()).isTrue();
        assertThat(graph.totalNodes()).isEqualTo(165);
        assertThat(graph.nodes()).hasSize(GraphBuilderService.MAX_NODES);
    }

    @Test
    @DisplayName("Should benchmark 300-node / 600-edge graph pruning under 500ms")
    void shouldPrune300Nodes600EdgesQuickly() {
        List<ForensicEntity> entities = new ArrayList<>(300);
        for (int i = 0; i < 300; i++) {
            entities.add(makeEntity(EntityType.IP_ADDRESS, "10.1." + (i / 256) + "." + (i % 256), i % 100, (i % 10) + 1));
        }
        List<EntityRelationship> relationships = new ArrayList<>(600);
        for (int i = 0; i < 600; i++) {
            ForensicEntity src = entities.get(i % 300);
            ForensicEntity tgt = entities.get((i * 7 + 13) % 300);
            if (!src.getId().equals(tgt.getId())) {
                relationships.add(makeRel(src, tgt, RelationshipType.COMMUNICATED_WITH, "R-NET-001", "0.80", (i % 5) + 1));
            }
        }
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(entities);
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(relationships);

        long startNanos = System.nanoTime();
        GraphResponse graph = service.buildGraph(invId, null, null, null, null);
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

        assertThat(graph.pruned()).isTrue();
        assertThat(graph.totalNodes()).isEqualTo(300);
        assertThat(graph.nodes()).hasSize(GraphBuilderService.MAX_NODES);
        assertThat(elapsedMs).isLessThan(500L);
    }

    @Test
    @DisplayName("Should expand immediate 1-hop neighbors using SQL-level investigation isolation")
    void shouldExpandNodeOneHop() {
        ForensicEntity center = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 70, 5);
        ForensicEntity neighbor = makeEntity(EntityType.HOSTNAME, "bastion-01", 40, 3);
        EntityRelationship rel = makeRel(center, neighbor, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90", 3);

        when(entityRepository.findByIdAndInvestigationId(center.getId(), invId)).thenReturn(Optional.of(center));
        when(relationshipRepository.findByInvestigationIdAndEntityId(invId, center.getId()))
                .thenReturn(List.of(rel));
        when(entityRepository.findAllById(Set.of(center.getId(), neighbor.getId())))
                .thenReturn(List.of(center, neighbor));

        GraphResponse expanded = service.expandNode(invId, center.getId());

        verify(relationshipRepository).findByInvestigationIdAndEntityId(invId, center.getId());
        assertThat(expanded.nodes()).hasSize(2);
        assertThat(expanded.edges()).hasSize(1);
        assertThat(expanded.pruned()).isFalse();
        assertThat(expanded.nodes()).anyMatch(n -> n.id().equals(center.getId()) && n.isCentral());
    }

    @Test
    @DisplayName("Should return scoped supporting events for an edge ordered deterministically")
    void shouldReturnScopedEdgeEvidence() {
        ForensicEntity src = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 70, 5);
        ForensicEntity tgt = makeEntity(EntityType.USER_ACCOUNT, "alice", 40, 3);
        EntityRelationship rel = makeRel(src, tgt, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90", 2);

        Instant t0 = Instant.parse("2026-12-30T10:00:00Z");
        ForensicEvent ev2 = makeEvent(invId, t0.plusSeconds(10), 2L);
        ForensicEvent ev1 = makeEvent(invId, t0, 1L);
        ForensicEvent foreignEv = makeEvent(UUID.randomUUID(), t0, 99L);

        when(relationshipRepository.findByIdAndInvestigationId(rel.getId(), invId))
                .thenReturn(Optional.of(rel));
        when(relationshipEvidenceRepository.findByRelationshipId(rel.getId()))
                .thenReturn(List.of(
                        new RelationshipEvidence(rel.getId(), ev2.getId(), UUID.randomUUID()),
                        new RelationshipEvidence(rel.getId(), ev1.getId(), UUID.randomUUID()),
                        new RelationshipEvidence(rel.getId(), foreignEv.getId(), UUID.randomUUID())
                ));
        when(eventRepository.findAllById(Set.of(ev2.getId(), ev1.getId(), foreignEv.getId())))
                .thenReturn(List.of(ev2, ev1, foreignEv));

        List<ForensicEventResponse> evidence = service.getEdgeEvidence(invId, rel.getId());
        assertThat(evidence).extracting(ForensicEventResponse::id)
                .containsExactly(ev1.getId(), ev2.getId());
    }

    @Test
    @DisplayName("Should throw ResourceNotFoundException when requesting edge evidence across investigations")
    void shouldRejectCrossInvestigationEdgeEvidence() {
        UUID missingRelId = UUID.randomUUID();
        when(relationshipRepository.findByIdAndInvestigationId(missingRelId, invId))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.getEdgeEvidence(invId, missingRelId))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    private ForensicEntity makeEntity(EntityType type, String value, int risk, int count) {
        ForensicEntity e = new ForensicEntity(invId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        e.setRiskScore(risk);
        e.setOccurrenceCount(count);
        return e;
    }

    private EntityRelationship makeRel(
            ForensicEntity src, ForensicEntity tgt, RelationshipType type, String rule, String confidence, int weight
    ) {
        EntityRelationship r = new EntityRelationship();
        r.setId(UUID.randomUUID());
        r.setInvestigationId(invId);
        r.setSourceEntityId(src.getId());
        r.setTargetEntityId(tgt.getId());
        r.setRelationshipType(type);
        r.setRuleCode(rule);
        r.setConfidenceScore(new BigDecimal(confidence));
        r.setWeight(weight);
        r.setSupportingEventCount(weight);
        r.setExplanation("Test edge");
        return r;
    }

    private ForensicEvent makeEvent(UUID investigationId, Instant ts, long recNum) {
        ForensicEvent ev = new ForensicEvent();
        ev.setId(UUID.randomUUID());
        ev.setInvestigationId(investigationId);
        ev.setEvidenceId(UUID.randomUUID());
        ev.setTimestampUtc(ts);
        ev.setRawRecordNumber(recNum);
        ev.setCategory(EventCategory.AUTHENTICATION);
        ev.setSeverity(EventSeverity.HIGH);
        ev.setOutcome(EventOutcome.FAILURE);
        ev.setEventType("AUTH_FAILED");
        ev.setParserName("TEST");
        ev.setEventFingerprint("b".repeat(64));
        ev.setRawPayload("raw line " + recNum);
        ev.setParsedAttributes("{}");
        return ev;
    }
}
