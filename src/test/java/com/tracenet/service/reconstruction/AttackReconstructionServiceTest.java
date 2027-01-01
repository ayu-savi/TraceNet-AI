package com.tracenet.service.reconstruction;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse;
import com.tracenet.api.reconstruction.dto.AttackReconstructionResponse.AttackPathDto;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.entity.*;
import com.tracenet.domain.event.*;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.*;
import com.tracenet.service.threat.MitreAttackMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AttackReconstructionServiceTest {

    @Mock private InvestigationRepository investigationRepository;
    @Mock private ForensicEntityRepository entityRepository;
    @Mock private EntityRelationshipRepository relationshipRepository;
    @Mock private RelationshipEvidenceRepository relationshipEvidenceRepository;
    @Mock private ForensicEventRepository eventRepository;
    @Mock private EventEntityRepository eventEntityRepository;
    @Mock private AlertRepository alertRepository;
    @Mock private EvidenceRepository evidenceRepository;

    private AttackReconstructionService service;
    private UUID invId;

    @BeforeEach
    void setUp() {
        service = new AttackReconstructionService(
                investigationRepository, entityRepository, relationshipRepository,
                relationshipEvidenceRepository, eventRepository, eventEntityRepository,
                alertRepository, evidenceRepository, new MitreAttackMapper(), new ObjectMapper()
        );
        invId = UUID.randomUUID();
    }

    @Test
    @DisplayName("Reconstructs multi-step attack path distinguishing OBSERVED vs INFERRED and flags deterministic UTC sort")
    @SuppressWarnings("unchecked")
    void reconstructsPathWithObservedAndInferredDistinction() {
        Instant t0 = Instant.parse("2026-12-30T10:00:00Z");
        Evidence evFile = new Evidence(
                invId, "auth.log", 1200, EvidenceFileType.AUTH_LOG, "text/plain",
                "a".repeat(64), "aa/bb/" + "a".repeat(64), "bastion-01", "Auth log", UUID.randomUUID()
        );
        evFile.setId(UUID.randomUUID());

        ForensicEntity attacker = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5", 85);
        ForensicEntity bastion = makeEntity(EntityType.HOSTNAME, "bastion-01", 60);
        ForensicEntity target = makeEntity(EntityType.IP_ADDRESS, "10.10.2.25", 70);

        EntityRelationship brute = makeRel(attacker, bastion, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001", "0.92", t0, t0.plusSeconds(20));
        EntityRelationship net = makeRel(bastion, target, RelationshipType.COMMUNICATED_WITH, "R-NET-001", "0.95", t0.plusSeconds(30), t0.plusSeconds(45));

        ForensicEvent ev1 = makeEvent(evFile.getId(), t0, 1L);
        ForensicEvent ev2 = makeEvent(evFile.getId(), t0.plusSeconds(30), 2L);

        Alert alert = new Alert();
        alert.setId(UUID.randomUUID());
        alert.setInvestigationId(invId);
        alert.setTitle("Brute force detected");
        alert.setRuleCode("R-AUTH-001");
        alert.setSeverity(AlertSeverity.HIGH);
        alert.setStatus(AlertStatus.OPEN);
        alert.setRiskScore(65);
        alert.setMitreTactic("Credential Access");
        alert.setMitreTechniqueId("T1110");
        alert.setMitreTechniqueName("Brute Force");
        alert.setPrimaryEntityId(attacker.getId());
        alert.setSupportingEventIds("[\"" + ev1.getId() + "\"]");

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(attacker, target, bastion));
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(brute, net));
        when(relationshipEvidenceRepository.findByRelationshipIdIn(any()))
                .thenReturn(List.of(
                        new RelationshipEvidence(brute.getId(), ev1.getId(), evFile.getId()),
                        new RelationshipEvidence(net.getId(), ev2.getId(), evFile.getId())
                ));
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId))
                .thenReturn(List.of(alert));
        when(evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(invId))
                .thenReturn(List.of(evFile));
        when(eventRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(ev1, ev2)));
        when(eventEntityRepository.findByEventIdIn(any()))
                .thenReturn(List.of(new EventEntity(ev1.getId(), attacker.getId(), EventEntityRole.SOURCE)));

        AttackReconstructionResponse res = service.reconstruct(invId, null, null, null, 300);

        assertThat(res.attackPaths()).hasSize(1);
        AttackPathDto path = res.attackPaths().get(0);
        assertThat(path.completeness()).isEqualTo("COMPLETE");
        assertThat(path.chronologicallyOrdered()).isTrue();
        assertThat(path.hasInferredSteps()).isTrue();
        assertThat(path.hasMissingEvidence()).isFalse();
        assertThat(path.steps()).hasSize(2);
        assertThat(path.steps().get(0).evidenceOrigin()).isEqualTo("INFERRED");
        assertThat(path.steps().get(1).evidenceOrigin()).isEqualTo("OBSERVED");
        assertThat(path.mitreTechniques()).containsExactly("T1110", "T1071");
        assertThat(res.mitreCoverage()).anyMatch(m -> m.techniqueId().equals("T1110") && m.associationType().equals("INFERRED"));
        assertThat(res.mitreCoverage()).anyMatch(m -> m.techniqueId().equals("T1071") && m.associationType().equals("OBSERVED"));
        assertThat(res.evidenceSources()).hasSize(1);
        assertThat(res.events().get(0).evidenceSha256()).isEqualTo("a".repeat(64));

        // Verify deterministic UTC sort order passed to repository
        ArgumentCaptor<Pageable> pageableCaptor = ArgumentCaptor.forClass(Pageable.class);
        verify(eventRepository).findAll(any(Specification.class), pageableCaptor.capture());
        List<String> sortProps = pageableCaptor.getValue().getSort().stream().map(Sort.Order::getProperty).toList();
        assertThat(sortProps).containsExactly("timestampUtc", "rawRecordNumber", "id");
    }

    @Test
    @DisplayName("Flags PARTIAL path when supporting evidence is missing and UNCERTAIN when confidence < 0.80")
    @SuppressWarnings("unchecked")
    void flagsPartialAndUncertainPaths() {
        Instant t0 = Instant.parse("2026-12-30T10:00:00Z");
        ForensicEntity a = makeEntity(EntityType.IP_ADDRESS, "10.0.0.1", 50);
        ForensicEntity b = makeEntity(EntityType.HOSTNAME, "srv-1", 40);
        ForensicEntity c = makeEntity(EntityType.IP_ADDRESS, "10.0.0.2", 45);
        ForensicEntity d = makeEntity(EntityType.HOSTNAME, "srv-2", 40);

        EntityRelationship missingEv = makeRel(a, b, RelationshipType.PIVOTED_TO, "R-PIVOT-001", "0.90", t0, t0);
        EntityRelationship lowConf = makeRel(c, d, RelationshipType.LOGIN_AFTER_FAILURE, "R-AUTH-002", "0.65", t0, t0);
        ForensicEvent ev = makeEvent(UUID.randomUUID(), t0, 1L);

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(a, b, c, d));
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(missingEv, lowConf));
        when(relationshipEvidenceRepository.findByRelationshipIdIn(any()))
                .thenReturn(List.of(new RelationshipEvidence(lowConf.getId(), ev.getId(), ev.getEvidenceId())));
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId)).thenReturn(List.of());
        when(evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(invId)).thenReturn(List.of());
        when(eventRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(ev)));
        when(eventEntityRepository.findByEventIdIn(any())).thenReturn(List.of());

        AttackReconstructionResponse res = service.reconstruct(invId, null, null, null, 300);

        assertThat(res.attackPaths()).anyMatch(p -> p.completeness().equals("PARTIAL") && p.hasMissingEvidence());
        assertThat(res.attackPaths()).anyMatch(p -> p.completeness().equals("UNCERTAIN") && p.uncertaintyNote().contains("below 80%"));
    }

    @Test
    @DisplayName("Prunes graphs exceeding 150 nodes and throws 404 for missing investigation")
    @SuppressWarnings("unchecked")
    void prunesLargeGraphAndRejectsMissingCase() {
        List<ForensicEntity> many = new ArrayList<>();
        for (int i = 0; i < 180; i++) {
            many.add(makeEntity(EntityType.IP_ADDRESS, "10.2.0." + i, i % 100));
        }
        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId)).thenReturn(many);
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId)).thenReturn(List.of());
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId)).thenReturn(List.of());
        when(evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(invId)).thenReturn(List.of());
        when(eventRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));

        AttackReconstructionResponse res = service.reconstruct(invId, null, null, null, 300);
        assertThat(res.graphPruned()).isTrue();
        assertThat(res.totalNodes()).isEqualTo(180);
        assertThat(res.nodes()).hasSize(AttackReconstructionService.MAX_NODES);

        UUID missingId = UUID.randomUUID();
        when(investigationRepository.existsById(missingId)).thenReturn(false);
        assertThatThrownBy(() -> service.reconstruct(missingId, null, null, null, 300))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    private ForensicEntity makeEntity(EntityType type, String value, int risk) {
        ForensicEntity e = new ForensicEntity(invId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        e.setRiskScore(risk);
        e.setOccurrenceCount(2);
        return e;
    }

    private EntityRelationship makeRel(
            ForensicEntity src, ForensicEntity tgt, RelationshipType type, String rule,
            String confidence, Instant first, Instant last
    ) {
        EntityRelationship r = new EntityRelationship();
        r.setId(UUID.randomUUID());
        r.setInvestigationId(invId);
        r.setSourceEntityId(src.getId());
        r.setTargetEntityId(tgt.getId());
        r.setRelationshipType(type);
        r.setRuleCode(rule);
        r.setConfidenceScore(new BigDecimal(confidence));
        r.setWeight(3);
        r.setSupportingEventCount(1);
        r.setExplanation("Explanation for " + rule);
        r.setFirstSeenUtc(first);
        r.setLastSeenUtc(last);
        return r;
    }

    private ForensicEvent makeEvent(UUID evidenceId, Instant ts, long rec) {
        ForensicEvent ev = new ForensicEvent();
        ev.setId(UUID.randomUUID());
        ev.setInvestigationId(invId);
        ev.setEvidenceId(evidenceId);
        ev.setTimestampUtc(ts);
        ev.setRawRecordNumber(rec);
        ev.setCategory(EventCategory.AUTHENTICATION);
        ev.setSeverity(EventSeverity.HIGH);
        ev.setOutcome(EventOutcome.FAILURE);
        ev.setEventType("AUTH_FAILED");
        ev.setParserName("AUTH_LOG");
        ev.setEventFingerprint("f".repeat(64));
        ev.setRawPayload("raw line " + rec);
        ev.setParsedAttributes("{}");
        return ev;
    }
}
