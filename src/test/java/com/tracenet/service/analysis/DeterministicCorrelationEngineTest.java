package com.tracenet.service.analysis;

import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.relationship.*;
import com.tracenet.service.analysis.DeterministicCorrelationEngine.EntityKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;

@ExtendWith(MockitoExtension.class)
class DeterministicCorrelationEngineTest {

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    @Mock
    private RelationshipEvidenceRepository evidenceLinkRepository;

    private DeterministicCorrelationEngine engine;
    private UUID investigationId;
    private UUID evidenceId;
    private List<EntityRelationship> savedRelationships;
    private List<RelationshipEvidence> savedLinks;

    @BeforeEach
    void setUp() {
        engine = new DeterministicCorrelationEngine(
                new EntityNormalizer(),
                relationshipRepository,
                evidenceLinkRepository
        );
        investigationId = UUID.randomUUID();
        evidenceId = UUID.randomUUID();
        savedRelationships = new ArrayList<>();
        savedLinks = new ArrayList<>();

        lenient().when(relationshipRepository
                .findByInvestigationIdAndSourceEntityIdAndTargetEntityIdAndRelationshipType(any(), any(), any(), any()))
                .thenAnswer(inv -> {
                    UUID invId = inv.getArgument(0);
                    UUID src = inv.getArgument(1);
                    UUID tgt = inv.getArgument(2);
                    RelationshipType type = inv.getArgument(3);
                    return savedRelationships.stream()
                            .filter(r -> r.getInvestigationId().equals(invId)
                                    && r.getSourceEntityId().equals(src)
                                    && r.getTargetEntityId().equals(tgt)
                                    && r.getRelationshipType() == type)
                            .findFirst();
                });

        lenient().when(relationshipRepository.save(any(EntityRelationship.class))).thenAnswer(inv -> {
            EntityRelationship rel = inv.getArgument(0);
            if (rel.getId() == null) {
                rel.setId(UUID.randomUUID());
                savedRelationships.add(rel);
            }
            return rel;
        });

        lenient().when(evidenceLinkRepository.existsByRelationshipIdAndEventId(any(), any()))
                .thenAnswer(inv -> {
                    UUID relId = inv.getArgument(0);
                    UUID evId = inv.getArgument(1);
                    return savedLinks.stream()
                            .anyMatch(l -> l.getRelationshipId().equals(relId) && l.getEventId().equals(evId));
                });

        lenient().when(evidenceLinkRepository.save(any(RelationshipEvidence.class))).thenAnswer(inv -> {
            RelationshipEvidence link = inv.getArgument(0);
            link.setId(UUID.randomUUID());
            savedLinks.add(link);
            return link;
        });

        lenient().when(evidenceLinkRepository.findByRelationshipId(any()))
                .thenAnswer(inv -> {
                    UUID relId = inv.getArgument(0);
                    return savedLinks.stream().filter(l -> l.getRelationshipId().equals(relId)).toList();
                });
    }

    @Test
    @DisplayName("Should trigger all 4 MVP correlation rules deterministically")
    void shouldTriggerAllFourMvpRules() {
        Instant base = Instant.parse("2026-12-30T10:00:00Z");

        ForensicEntity attackerIp = entity(EntityType.IP_ADDRESS, "203.0.113.5");
        ForensicEntity targetUser = entity(EntityType.USER_ACCOUNT, "alice");
        ForensicEntity bastionHost = entity(EntityType.HOSTNAME, "bastion-01");
        ForensicEntity internalIp = entity(EntityType.IP_ADDRESS, "10.0.5.20");
        ForensicEntity c2Domain = entity(EntityType.DOMAIN, "c2.evil.test");

        Map<EntityKey, ForensicEntity> index = Map.of(
                new EntityKey(EntityType.IP_ADDRESS, "203.0.113.5"), attackerIp,
                new EntityKey(EntityType.USER_ACCOUNT, "alice"), targetUser,
                new EntityKey(EntityType.HOSTNAME, "bastion-01"), bastionHost,
                new EntityKey(EntityType.IP_ADDRESS, "10.0.5.20"), internalIp,
                new EntityKey(EntityType.DOMAIN, "c2.evil.test"), c2Domain
        );

        List<ForensicEvent> events = List.of(
                event(base.plusSeconds(0), EventCategory.AUTHENTICATION, EventOutcome.FAILURE, "203.0.113.5", null, "alice", "bastion-01", null),
                event(base.plusSeconds(15), EventCategory.AUTHENTICATION, EventOutcome.FAILURE, "203.0.113.5", null, "alice", "bastion-01", null),
                event(base.plusSeconds(30), EventCategory.AUTHENTICATION, EventOutcome.FAILURE, "203.0.113.5", null, "alice", "bastion-01", null),
                event(base.plusSeconds(90), EventCategory.AUTHENTICATION, EventOutcome.SUCCESS, "203.0.113.5", null, "alice", "bastion-01", null),
                event(base.plusSeconds(180), EventCategory.NETWORK, EventOutcome.SUCCESS, "203.0.113.5", "10.0.5.20", "alice", "bastion-01", "c2.evil.test")
        );

        int touched = engine.correlate(investigationId, events, index);

        assertThat(touched).isGreaterThanOrEqualTo(4);
        assertThat(savedRelationships).anyMatch(r ->
                "R-AUTH-001".equals(r.getRuleCode()) && r.getRelationshipType() == RelationshipType.BRUTE_FORCE_TARGET);
        assertThat(savedRelationships).anyMatch(r ->
                "R-AUTH-002".equals(r.getRuleCode()) && r.getRelationshipType() == RelationshipType.LOGIN_AFTER_FAILURE);
        assertThat(savedRelationships).anyMatch(r ->
                "R-NET-001".equals(r.getRuleCode()) && r.getRelationshipType() == RelationshipType.COMMUNICATED_WITH);
        assertThat(savedRelationships).anyMatch(r ->
                "R-NET-001".equals(r.getRuleCode()) && r.getRelationshipType() == RelationshipType.QUERIED_DOMAIN);
        assertThat(savedRelationships).anyMatch(r ->
                "R-PIVOT-001".equals(r.getRuleCode()) && r.getRelationshipType() == RelationshipType.PIVOTED_TO);
        assertThat(savedLinks).isNotEmpty();
    }

    private ForensicEntity entity(EntityType type, String value) {
        ForensicEntity e = new ForensicEntity(investigationId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        return e;
    }

    private ForensicEvent event(
            Instant ts, EventCategory category, EventOutcome outcome,
            String srcIp, String dstIp, String user, String host, String domain
    ) {
        ForensicEvent ev = new ForensicEvent();
        ev.setId(UUID.randomUUID());
        ev.setInvestigationId(investigationId);
        ev.setEvidenceId(evidenceId);
        ev.setTimestampUtc(ts);
        ev.setCategory(category);
        ev.setOutcome(outcome);
        ev.setSourceIp(srcIp);
        ev.setDestinationIp(dstIp);
        ev.setUsername(user);
        ev.setHostname(host);
        ev.setDomain(domain);
        return ev;
    }
}
