package com.tracenet.service.threat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.threat.dto.AlertResponse;
import com.tracenet.api.threat.dto.TriageAlertRequest;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntityRepository;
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

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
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
}
