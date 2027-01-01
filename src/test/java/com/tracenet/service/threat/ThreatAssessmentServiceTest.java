package com.tracenet.service.threat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.threat.dto.AlertResponse;
import com.tracenet.api.threat.dto.MitreSummaryResponse;
import com.tracenet.api.threat.dto.TriageAlertRequest;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.EventObservationGroupRepository;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ThreatAssessmentServiceTest {

    @Mock
    private InvestigationRepository investigationRepository;

    @Mock
    private AlertRepository alertRepository;

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private ForensicEventRepository eventRepository;

    @Mock
    private EntityRelationshipRepository relationshipRepository;

    @Mock
    private RelationshipEvidenceRepository relationshipEvidenceRepository;

    @Mock
    private EventObservationGroupRepository observationGroupRepository;

    @Mock
    private AuditLogRepository auditLogRepository;

    private ThreatAssessmentService service;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper();
        RiskAssessmentEngine riskEngine = new RiskAssessmentEngine(
                relationshipRepository,
                relationshipEvidenceRepository,
                observationGroupRepository,
                entityRepository,
                alertRepository,
                new MitreAttackMapper(),
                objectMapper
        );
        service = new ThreatAssessmentService(
                investigationRepository,
                alertRepository,
                entityRepository,
                eventRepository,
                riskEngine,
                auditLogRepository,
                objectMapper
        );
    }

    @Test
    @DisplayName("Should triage alert status, record actor metadata, and log audit entry")
    void shouldTriageAlertAndWriteAuditLog() {
        UUID invId = UUID.randomUUID();
        UUID alertId = UUID.randomUUID();
        UUID actorId = UUID.randomUUID();

        Alert alert = new Alert();
        alert.setId(alertId);
        alert.setInvestigationId(invId);
        alert.setTitle("Brute Force");
        alert.setDescription("Repeated SSH failures");
        alert.setRuleCode("R-AUTH-001");
        alert.setSeverity(AlertSeverity.MEDIUM);
        alert.setStatus(AlertStatus.OPEN);
        alert.setRiskScore(45);

        when(alertRepository.findByIdAndInvestigationId(alertId, invId)).thenReturn(Optional.of(alert));
        when(alertRepository.save(any(Alert.class))).thenAnswer(inv -> inv.getArgument(0));

        AlertResponse updated = service.triageAlert(
                invId,
                alertId,
                new TriageAlertRequest(AlertStatus.ACKNOWLEDGED, "Escalated to SOC Tier 2"),
                actorId,
                "127.0.0.1",
                "JUnit"
        );

        assertThat(updated.status()).isEqualTo(AlertStatus.ACKNOWLEDGED);
        assertThat(updated.triagedById()).isEqualTo(actorId);
        assertThat(updated.triagedAt()).isNotNull();
        assertThat(updated.triageNotes()).isEqualTo("Escalated to SOC Tier 2");

        ArgumentCaptor<AuditLog> auditCaptor = ArgumentCaptor.forClass(AuditLog.class);
        verify(auditLogRepository).save(auditCaptor.capture());
        assertThat(auditCaptor.getValue().getAction()).isEqualTo("ALERT_TRIAGED");
        assertThat(auditCaptor.getValue().getDetails()).contains("ACKNOWLEDGED");
    }

    @Test
    @DisplayName("Should return scoped supporting events for an alert ordered deterministically")
    void shouldReturnScopedAlertEvidence() {
        UUID invId = UUID.randomUUID();
        UUID alertId = UUID.randomUUID();
        Instant t0 = Instant.parse("2026-12-30T10:00:00Z");

        ForensicEvent ev2 = makeEvent(invId, t0.plusSeconds(15), 2L);
        ForensicEvent ev1 = makeEvent(invId, t0, 1L);
        ForensicEvent foreignEv = makeEvent(UUID.randomUUID(), t0, 99L);

        Alert alert = new Alert();
        alert.setId(alertId);
        alert.setInvestigationId(invId);
        alert.setSupportingEventIds(String.format("[\"%s\",\"%s\",\"%s\",\"not-a-uuid\"]",
                ev2.getId(), ev1.getId(), foreignEv.getId()));

        when(alertRepository.findByIdAndInvestigationId(alertId, invId)).thenReturn(Optional.of(alert));
        when(eventRepository.findAllById(Set.of(ev2.getId(), ev1.getId(), foreignEv.getId())))
                .thenReturn(List.of(ev2, ev1, foreignEv));

        List<ForensicEventResponse> evidence = service.getAlertEvidence(invId, alertId);
        assertThat(evidence).extracting(ForensicEventResponse::id)
                .containsExactly(ev1.getId(), ev2.getId());
    }

    @Test
    @DisplayName("Should reject alert evidence request when alert is outside investigation")
    void shouldRejectCrossInvestigationAlertEvidence() {
        UUID invId = UUID.randomUUID();
        UUID missingAlertId = UUID.randomUUID();
        when(alertRepository.findByIdAndInvestigationId(missingAlertId, invId)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.getAlertEvidence(invId, missingAlertId))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    @Test
    @DisplayName("Should group non-dismissed alerts by MITRE tactic/technique and reject missing investigation")
    void shouldBuildMitreSummaryAndValidateInvestigation() {
        UUID invId = UUID.randomUUID();
        UUID missingInv = UUID.randomUUID();

        Alert openAlert = new Alert();
        openAlert.setId(UUID.randomUUID());
        openAlert.setInvestigationId(invId);
        openAlert.setStatus(AlertStatus.OPEN);
        openAlert.setSeverity(AlertSeverity.HIGH);
        openAlert.setRiskScore(60);
        openAlert.setMitreTactic("Credential Access");
        openAlert.setMitreTechniqueId("T1110");
        openAlert.setMitreTechniqueName("Brute Force");

        Alert dismissedAlert = new Alert();
        dismissedAlert.setId(UUID.randomUUID());
        dismissedAlert.setInvestigationId(invId);
        dismissedAlert.setStatus(AlertStatus.DISMISSED);
        dismissedAlert.setSeverity(AlertSeverity.CRITICAL);
        dismissedAlert.setRiskScore(90);
        dismissedAlert.setMitreTactic("Lateral Movement");
        dismissedAlert.setMitreTechniqueId("T1021");
        dismissedAlert.setMitreTechniqueName("Remote Services");

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(investigationRepository.existsById(missingInv)).thenReturn(false);
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId))
                .thenReturn(List.of(openAlert, dismissedAlert));

        MitreSummaryResponse summary = service.getMitreSummary(invId);
        assertThat(summary.activeTechniqueCount()).isEqualTo(1);
        assertThat(summary.tactics()).hasSize(1);
        assertThat(summary.tactics().get(0).tactic()).isEqualTo("Credential Access");

        assertThatThrownBy(() -> service.getMitreSummary(missingInv))
                .isInstanceOf(ResourceNotFoundException.class);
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
        ev.setParserName("AUTH_LOG");
        ev.setEventFingerprint("c".repeat(64));
        ev.setRawPayload("raw line " + recNum);
        ev.setParsedAttributes("{}");
        return ev;
    }
}
