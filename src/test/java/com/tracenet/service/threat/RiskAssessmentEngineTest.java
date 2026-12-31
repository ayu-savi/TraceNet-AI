package com.tracenet.service.threat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.relationship.*;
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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class RiskAssessmentEngineTest {

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    @Mock
    private RelationshipEvidenceRepository relationshipEvidenceRepository;

    @Mock
    private EventObservationGroupRepository observationGroupRepository;

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private AlertRepository alertRepository;

    private RiskAssessmentEngine engine;
    private UUID invId;
    private List<Alert> savedAlerts;

    @BeforeEach
    void setUp() {
        engine = new RiskAssessmentEngine(
                relationshipRepository,
                relationshipEvidenceRepository,
                observationGroupRepository,
                entityRepository,
                alertRepository,
                new MitreAttackMapper(),
                new ObjectMapper()
        );
        invId = UUID.randomUUID();
        savedAlerts = new ArrayList<>();

        lenient().when(alertRepository.findByInvestigationIdAndRuleCodeAndPrimaryEntityId(any(), any(), any()))
                .thenReturn(Optional.empty());
        lenient().when(alertRepository.save(any(Alert.class))).thenAnswer(inv -> {
            Alert a = inv.getArgument(0);
            if (a.getId() == null) a.setId(UUID.randomUUID());
            savedAlerts.add(a);
            return a;
        });
    }

    @Test
    @DisplayName("Should enforce per-rule caps and logarithmic duplicate damping")
    void shouldEnforcePerRuleCapsAndDamping() {
        double oneGroup = engine.calculateRuleContribution("R-AUTH-001", 1);
        double fiveGroups = engine.calculateRuleContribution("R-AUTH-001", 5);
        double tenThousandGroups = engine.calculateRuleContribution("R-AUTH-001", 10_000);

        assertThat(oneGroup).isEqualTo(20.0);
        assertThat(fiveGroups).isGreaterThan(oneGroup).isLessThanOrEqualTo(45.0);
        assertThat(tenThousandGroups).isEqualTo(45.0); // Strict cap prevents scanner inflation
        assertThat(engine.scoreToSeverity((int) tenThousandGroups)).isEqualTo(AlertSeverity.MEDIUM);
    }

    @Test
    @DisplayName("Should aggregate case risk using max-dominant damped formula")
    void shouldAggregateMaxDominantRisk() {
        int single = engine.aggregateCaseRisk(List.of(45.0));
        int chained = engine.aggregateCaseRisk(List.of(85.0, 40.0, 30.0));
        int overflow = engine.aggregateCaseRisk(List.of(98.0, 90.0, 80.0));

        assertThat(single).isEqualTo(45);
        assertThat(chained).isGreaterThan(85).isLessThan(100);
        assertThat(overflow).isEqualTo(100);
    }

    @Test
    @DisplayName("Should deduplicate observation groups and apply 4-node causal pivot bonus")
    void shouldDeduplicateObservationGroupsAndAwardPivotBonus() {
        ForensicEntity attacker = makeEntity(EntityType.IP_ADDRESS, "203.0.113.5");
        ForensicEntity user = makeEntity(EntityType.USER_ACCOUNT, "alice");
        ForensicEntity bastion = makeEntity(EntityType.HOSTNAME, "bastion-01");
        ForensicEntity target = makeEntity(EntityType.IP_ADDRESS, "10.0.5.20");

        EntityRelationship brute = makeRel(attacker, bastion, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001");
        EntityRelationship login = makeRel(attacker, user, RelationshipType.LOGIN_AFTER_FAILURE, "R-AUTH-002");
        EntityRelationship pivot = makeRel(attacker, target, RelationshipType.PIVOTED_TO, "R-PIVOT-001");

        // Two cross-sensor events grouped as ONE observation group
        UUID canonicalEv = UUID.randomUUID();
        UUID duplicateEv = UUID.randomUUID();
        EventObservationGroup group = new EventObservationGroup(
                UUID.randomUUID(), invId, canonicalEv, duplicateEv, BigDecimal.ONE
        );

        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(brute, login, pivot));
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(attacker, user, bastion, target));
        when(observationGroupRepository.findByInvestigationId(invId)).thenReturn(List.of(group));
        when(relationshipEvidenceRepository.findByRelationshipId(brute.getId()))
                .thenReturn(List.of(
                        new RelationshipEvidence(brute.getId(), canonicalEv, UUID.randomUUID()),
                        new RelationshipEvidence(brute.getId(), duplicateEv, UUID.randomUUID())
                ));
        when(relationshipEvidenceRepository.findByRelationshipId(login.getId())).thenReturn(List.of());
        when(relationshipEvidenceRepository.findByRelationshipId(pivot.getId())).thenReturn(List.of());

        RiskAssessmentEngine.AssessmentResult result = engine.assess(invId);

        assertThat(result.alertsGeneratedOrUpdated()).isEqualTo(3);
        assertThat(result.causalPivotBonusCount()).isEqualTo(1);
        assertThat(result.investigationRiskScore()).isGreaterThanOrEqualTo(75);
        assertThat(result.overallSeverity()).isEqualTo(AlertSeverity.CRITICAL);

        Alert bruteAlert = savedAlerts.stream()
                .filter(a -> "R-AUTH-001".equals(a.getRuleCode()))
                .findFirst().orElseThrow();
        // Distinct observation groups must be 1 (not 2) because of the observation group link
        assertThat(bruteAlert.getScoreBreakdown()).contains("\"distinctObservationGroups\":1");
        assertThat(bruteAlert.getMitreTechniqueId()).isEqualTo("T1110");
    }

    private ForensicEntity makeEntity(EntityType type, String value) {
        ForensicEntity e = new ForensicEntity(invId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        return e;
    }

    private EntityRelationship makeRel(
            ForensicEntity src, ForensicEntity tgt, RelationshipType type, String rule
    ) {
        EntityRelationship r = new EntityRelationship();
        r.setId(UUID.randomUUID());
        r.setInvestigationId(invId);
        r.setSourceEntityId(src.getId());
        r.setTargetEntityId(tgt.getId());
        r.setRelationshipType(type);
        r.setRuleCode(rule);
        r.setConfidenceScore(new BigDecimal("0.90"));
        r.setWeight(2);
        r.setSupportingEventCount(1);
        r.setExplanation("Correlated via " + rule);
        return r;
    }
}
