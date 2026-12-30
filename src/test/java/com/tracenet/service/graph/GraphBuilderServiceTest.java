package com.tracenet.service.graph;

import com.tracenet.api.graph.dto.GraphNodeDto;
import com.tracenet.api.graph.dto.GraphResponse;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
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
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GraphBuilderServiceTest {

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    private GraphBuilderService service;
    private UUID invId;

    @BeforeEach
    void setUp() {
        service = new GraphBuilderService(entityRepository, relationshipRepository);
        invId = UUID.randomUUID();
    }

    @Test
    @DisplayName("Should compute node degrees, mark central node, and apply filters")
    void shouldComputeDegreesAndApplyFilters() {
        ForensicEntity ip1 = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 80, 10);
        ForensicEntity user1 = makeEntity(EntityType.USER_ACCOUNT, "alice", 30, 5);
        ForensicEntity dom1 = makeEntity(EntityType.DOMAIN, "c2.test", 60, 4);

        EntityRelationship r1 = makeRel(ip1, user1, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90");
        EntityRelationship r2 = makeRel(ip1, dom1, RelationshipType.QUERIED_DOMAIN, "R-NET-001", "0.70");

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

        GraphResponse filtered = service.buildGraph(invId, null, null, new BigDecimal("0.85"), Set.of("R-AUTH-001"));
        assertThat(filtered.edges()).hasSize(1);
        assertThat(filtered.edges().get(0).ruleCode()).isEqualTo("R-AUTH-001");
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
    @DisplayName("Should expand immediate 1-hop neighbors for a selected node")
    void shouldExpandNodeOneHop() {
        ForensicEntity center = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 70, 5);
        ForensicEntity neighbor = makeEntity(EntityType.HOSTNAME, "bastion-01", 40, 3);
        EntityRelationship rel = makeRel(center, neighbor, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.90");

        when(entityRepository.findByIdAndInvestigationId(center.getId(), invId)).thenReturn(Optional.of(center));
        when(relationshipRepository.findBySourceEntityIdOrTargetEntityId(center.getId(), center.getId()))
                .thenReturn(List.of(rel));
        when(entityRepository.findAllById(Set.of(center.getId(), neighbor.getId())))
                .thenReturn(List.of(center, neighbor));

        GraphResponse expanded = service.expandNode(invId, center.getId());

        assertThat(expanded.nodes()).hasSize(2);
        assertThat(expanded.edges()).hasSize(1);
        assertThat(expanded.pruned()).isFalse();
        assertThat(expanded.nodes()).anyMatch(n -> n.id().equals(center.getId()) && n.isCentral());
    }

    private ForensicEntity makeEntity(EntityType type, String value, int risk, int count) {
        ForensicEntity e = new ForensicEntity(invId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        e.setRiskScore(risk);
        e.setOccurrenceCount(count);
        return e;
    }

    private EntityRelationship makeRel(
            ForensicEntity src, ForensicEntity tgt, RelationshipType type, String rule, String confidence
    ) {
        EntityRelationship r = new EntityRelationship();
        r.setId(UUID.randomUUID());
        r.setInvestigationId(invId);
        r.setSourceEntityId(src.getId());
        r.setTargetEntityId(tgt.getId());
        r.setRelationshipType(type);
        r.setRuleCode(rule);
        r.setConfidenceScore(new BigDecimal(confidence));
        r.setWeight(2);
        r.setSupportingEventCount(2);
        r.setExplanation("Test edge");
        return r;
    }
}
