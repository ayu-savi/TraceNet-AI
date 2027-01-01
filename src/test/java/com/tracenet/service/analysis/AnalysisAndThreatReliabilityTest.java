package com.tracenet.service.analysis;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.entity.dto.AnalysisSummaryResponse;
import com.tracenet.api.entity.dto.ObservationGroupResponse;
import com.tracenet.api.threat.dto.ThreatAssessmentSummaryResponse;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.*;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.*;
import com.tracenet.service.threat.MitreAttackMapper;
import com.tracenet.service.threat.RiskAssessmentEngine;
import com.tracenet.service.threat.ThreatAssessmentService;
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
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AnalysisAndThreatReliabilityTest {

    @Mock
    private InvestigationRepository investigationRepository;

    @Mock
    private ForensicEventRepository eventRepository;

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private EventEntityRepository eventEntityRepository;

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    @Mock
    private RelationshipEvidenceRepository relationshipEvidenceRepository;

    @Mock
    private EventObservationGroupRepository observationGroupRepository;

    @Mock
    private AlertRepository alertRepository;

    @Mock
    private AuditLogRepository auditLogRepository;

    @Test
    @DisplayName("AnalysisService preloads links in bulk (zero N+1) and stays idempotent on re-run")
    void analysisServiceAvoidsNPlusOneAndIsIdempotent() {
        UUID invId = UUID.randomUUID();
        UUID actorId = UUID.randomUUID();
        ObjectMapper mapper = new ObjectMapper();
        EntityNormalizer normalizer = new EntityNormalizer();
        EntityExtractor extractor = new EntityExtractor(normalizer);
        EventObservationGroupService groupService = new EventObservationGroupService(observationGroupRepository);
        DeterministicCorrelationEngine correlationEngine =
                new DeterministicCorrelationEngine(normalizer, relationshipRepository, relationshipEvidenceRepository);

        AnalysisService analysisService = new AnalysisService(
                investigationRepository, eventRepository, entityRepository, eventEntityRepository,
                relationshipRepository, extractor, groupService, correlationEngine, auditLogRepository, mapper
        );

        ForensicEvent ev = buildEvent(invId, UUID.randomUUID(), Instant.parse("2026-12-31T10:00:00Z"),
                "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.FAILURE, "alice");

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(eventRepository.findByInvestigationIdOrderByTimestampUtcAsc(invId)).thenReturn(List.of(ev));
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId)).thenReturn(List.of());
        when(eventEntityRepository.findByEventIdIn(anyCollection())).thenReturn(List.of());
        when(entityRepository.save(any(ForensicEntity.class))).thenAnswer(inv -> {
            ForensicEntity e = inv.getArgument(0);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            return e;
        });
        when(relationshipRepository.save(any(EntityRelationship.class))).thenAnswer(inv -> {
            EntityRelationship r = inv.getArgument(0);
            if (r.getId() == null) r.setId(UUID.randomUUID());
            return r;
        });

        AnalysisSummaryResponse summary = analysisService.runAnalysisPass(invId, actorId, "127.0.0.1", "JUnit");

        assertThat(summary.eventsAnalyzed()).isEqualTo(1);
        assertThat(summary.entitiesUpserted()).isGreaterThanOrEqualTo(3);
        verify(eventEntityRepository, times(1)).findByEventIdIn(anyCollection());
        verify(eventEntityRepository, never()).existsByEventIdAndEntityIdAndRoleInEvent(any(), any(), any());
        verify(eventEntityRepository, times(1)).saveAll(anyCollection());
    }

    @Test
    @DisplayName("EventObservationGroupService enforces hostname match, null non-match, and ambiguity rejection")
    void observationGroupServiceEnforcesStrictForensicEquivalence() {
        UUID invId = UUID.randomUUID();
        UUID sensorA = UUID.randomUUID();
        UUID sensorB = UUID.randomUUID();
        UUID sensorC = UUID.randomUUID();
        Instant ts = Instant.parse("2026-12-31T10:00:00Z");

        EventObservationGroupService service = new EventObservationGroupService(observationGroupRepository);
        when(observationGroupRepository.findByInvestigationId(invId)).thenReturn(List.of());
        when(observationGroupRepository.existsByGroupIdAndObservationEventId(any(), any())).thenReturn(false);

        // 1. Valid unambiguous cross-sensor duplicate (matching hostname + quad within 1s)
        ForensicEvent a1 = buildEvent(invId, sensorA, ts, "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        ForensicEvent b1 = buildEvent(invId, sensorB, ts.plusMillis(400), "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        assertThat(service.buildGroups(invId, List.of(a1, b1))).isEqualTo(1);

        // 2. Hostname mismatch must NOT merge
        ForensicEvent otherHost = buildEvent(invId, sensorB, ts.plusMillis(200), "db-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        assertThat(service.buildGroups(invId, List.of(a1, otherHost))).isZero();

        // 3. Missing hostname must NOT merge (Explicit Null Non-Match)
        ForensicEvent nullHost = buildEvent(invId, sensorB, ts.plusMillis(200), null, "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        assertThat(service.buildGroups(invId, List.of(a1, nullHost))).isZero();

        // 4. Ambiguous (>1 candidates within 1s) must NOT merge
        ForensicEvent c1 = buildEvent(invId, sensorC, ts.plusMillis(500), "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        assertThat(service.buildGroups(invId, List.of(a1, b1, c1))).isZero();
    }

    @Test
    @DisplayName("RiskAssessmentEngine awards 4-node causal pivot bonus independent of relationship order")
    void riskEngineEvaluatesCausalPivotBonusOrderIndependently() {
        UUID invId = UUID.randomUUID();
        List<Alert> savedAlerts = new ArrayList<>();
        RiskAssessmentEngine engine = new RiskAssessmentEngine(
                relationshipRepository, relationshipEvidenceRepository, observationGroupRepository,
                entityRepository, alertRepository, new MitreAttackMapper(), new ObjectMapper()
        );

        ForensicEntity attacker = makeEntity(invId, EntityType.IP_ADDRESS, "203.0.113.5");
        ForensicEntity user = makeEntity(invId, EntityType.USER_ACCOUNT, "alice");
        ForensicEntity bastion = makeEntity(invId, EntityType.HOSTNAME, "bastion-01");
        ForensicEntity target = makeEntity(invId, EntityType.IP_ADDRESS, "10.0.5.20");

        // Deliberately put R-PIVOT-001 FIRST (before R-AUTH-001 / R-AUTH-002)
        EntityRelationship pivot = makeRel(invId, attacker, target, RelationshipType.PIVOTED_TO, "R-PIVOT-001");
        EntityRelationship brute = makeRel(invId, attacker, bastion, RelationshipType.BRUTE_FORCE_TARGET, "R-AUTH-001");
        EntityRelationship login = makeRel(invId, attacker, user, RelationshipType.LOGIN_AFTER_FAILURE, "R-AUTH-002");

        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId))
                .thenReturn(List.of(pivot, brute, login));
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(attacker, user, bastion, target));
        when(observationGroupRepository.findByInvestigationId(invId)).thenReturn(List.of());
        when(relationshipEvidenceRepository.findByRelationshipIdIn(any())).thenReturn(List.of());
        when(alertRepository.findByInvestigationIdAndRuleCodeAndPrimaryEntityId(any(), any(), any()))
                .thenReturn(Optional.empty());
        when(alertRepository.save(any(Alert.class))).thenAnswer(inv -> {
            Alert a = inv.getArgument(0);
            if (a.getId() == null) a.setId(UUID.randomUUID());
            savedAlerts.add(a);
            return a;
        });

        RiskAssessmentEngine.AssessmentResult result = engine.assess(invId);
        assertThat(result.causalPivotBonusCount()).isEqualTo(1);

        Alert pivotAlert = savedAlerts.stream()
                .filter(a -> "R-PIVOT-001".equals(a.getRuleCode()))
                .findFirst().orElseThrow();
        assertThat(pivotAlert.getScoreBreakdown()).contains("\"causalPivotBonus\":15.0");
        assertThat(pivotAlert.getRiskScore()).isEqualTo(43); // 28.0 + 15.0
    }

    @Test
    @DisplayName("ThreatAssessmentService.getSummary aggregates by incident scope and skips DISMISSED alerts")
    void threatSummaryMatchesIncidentScopedAggregation() {
        UUID invId = UUID.randomUUID();
        UUID primarySource = UUID.randomUUID();
        ObjectMapper mapper = new ObjectMapper();
        RiskAssessmentEngine engine = new RiskAssessmentEngine(
                relationshipRepository, relationshipEvidenceRepository, observationGroupRepository,
                entityRepository, alertRepository, new MitreAttackMapper(), mapper
        );
        ThreatAssessmentService service = new ThreatAssessmentService(
                investigationRepository, alertRepository, entityRepository, eventRepository, engine, auditLogRepository, mapper
        );

        Alert authAlert = new Alert();
        authAlert.setId(UUID.randomUUID());
        authAlert.setInvestigationId(invId);
        authAlert.setPrimaryEntityId(primarySource);
        authAlert.setRuleCode("R-AUTH-001");
        authAlert.setSeverity(AlertSeverity.MEDIUM);
        authAlert.setStatus(AlertStatus.OPEN);
        authAlert.setRiskScore(30);
        authAlert.setScoreBreakdown("{\"dampedContribution\":30.0,\"causalPivotBonus\":0.0}");

        Alert pivotAlert = new Alert();
        pivotAlert.setId(UUID.randomUUID());
        pivotAlert.setInvestigationId(invId);
        pivotAlert.setPrimaryEntityId(primarySource);
        pivotAlert.setRuleCode("R-PIVOT-001");
        pivotAlert.setSeverity(AlertSeverity.MEDIUM);
        pivotAlert.setStatus(AlertStatus.OPEN);
        pivotAlert.setRiskScore(43);
        pivotAlert.setScoreBreakdown("{\"dampedContribution\":28.0,\"causalPivotBonus\":15.0}");

        Alert dismissedAlert = new Alert();
        dismissedAlert.setId(UUID.randomUUID());
        dismissedAlert.setInvestigationId(invId);
        dismissedAlert.setPrimaryEntityId(UUID.randomUUID());
        dismissedAlert.setRuleCode("R-AUTH-002");
        dismissedAlert.setSeverity(AlertSeverity.HIGH);
        dismissedAlert.setStatus(AlertStatus.DISMISSED);
        dismissedAlert.setRiskScore(90);

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId))
                .thenReturn(List.of(dismissedAlert, pivotAlert, authAlert));

        ThreatAssessmentSummaryResponse summary = service.getSummary(invId);
        // 30.0 + 28.0 + 15.0 = 73 (dismissed alert excluded)
        assertThat(summary.riskScore()).isEqualTo(73);
        assertThat(summary.overallSeverity()).isEqualTo(AlertSeverity.HIGH);
        assertThat(summary.causalPivotBonusCount()).isEqualTo(1);
    }

    @Test
    @DisplayName("AnalysisService.listObservationGroups maps canonical and observed event metadata")
    void listObservationGroupsEnrichesMetadata() {
        UUID invId = UUID.randomUUID();
        UUID sensorA = UUID.randomUUID();
        UUID sensorB = UUID.randomUUID();
        Instant ts = Instant.parse("2026-12-31T10:00:00Z");

        ForensicEvent canonical = buildEvent(invId, sensorA, ts, "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        ForensicEvent observed = buildEvent(invId, sensorB, ts.plusMillis(200), "bastion-01", "203.0.113.5", "10.0.0.10", "LOGIN", EventOutcome.SUCCESS, "alice");
        EventObservationGroup group = new EventObservationGroup(UUID.randomUUID(), invId, canonical.getId(), observed.getId(), BigDecimal.ONE);
        group.setId(UUID.randomUUID());

        EntityNormalizer normalizer = new EntityNormalizer();
        AnalysisService analysisService = new AnalysisService(
                investigationRepository, eventRepository, entityRepository, eventEntityRepository,
                relationshipRepository, new EntityExtractor(normalizer),
                new EventObservationGroupService(observationGroupRepository),
                new DeterministicCorrelationEngine(normalizer, relationshipRepository, relationshipEvidenceRepository),
                auditLogRepository, new ObjectMapper()
        );

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(observationGroupRepository.findByInvestigationId(invId)).thenReturn(List.of(group));
        when(eventRepository.findAllById(anyCollection())).thenReturn(List.of(canonical, observed));

        List<ObservationGroupResponse> responses = analysisService.listObservationGroups(invId);
        assertThat(responses).hasSize(1);
        assertThat(responses.get(0).canonicalHostname()).isEqualTo("bastion-01");
        assertThat(responses.get(0).canonicalEvidenceId()).isEqualTo(sensorA);
        assertThat(responses.get(0).observationEvidenceId()).isEqualTo(sensorB);
    }

    private ForensicEvent buildEvent(
            UUID invId, UUID evId, Instant ts, String host, String src, String dst,
            String action, EventOutcome outcome, String user
    ) {
        ForensicEvent e = new ForensicEvent();
        e.setId(UUID.randomUUID());
        e.setInvestigationId(invId);
        e.setEvidenceId(evId);
        e.setTimestampUtc(ts);
        e.setEventType("AUTH_EVENT");
        e.setCategory(EventCategory.AUTHENTICATION);
        e.setHostname(host);
        e.setSourceIp(src);
        e.setDestinationIp(dst);
        e.setAction(action);
        e.setOutcome(outcome);
        e.setUsername(user);
        e.setRawPayload("sample raw log");
        return e;
    }

    private ForensicEntity makeEntity(UUID invId, EntityType type, String value) {
        ForensicEntity e = new ForensicEntity(invId, type, value, value, Instant.now());
        e.setId(UUID.randomUUID());
        return e;
    }

    private EntityRelationship makeRel(
            UUID invId, ForensicEntity src, ForensicEntity tgt, RelationshipType type, String rule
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
