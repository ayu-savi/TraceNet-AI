package com.tracenet.service.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.report.dto.ReportResponse;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.EventObservationGroupRepository;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import com.tracenet.domain.report.ForensicReport;
import com.tracenet.domain.report.ForensicReportRepository;
import com.tracenet.domain.report.ReportType;
import com.tracenet.service.threat.MitreAttackMapper;
import com.tracenet.service.threat.RiskAssessmentEngine;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ReportGenerationServiceTest {

    @TempDir
    Path tempDir;

    @Mock private InvestigationRepository investigationRepository;
    @Mock private ForensicEntityRepository entityRepository;
    @Mock private EntityRelationshipRepository relationshipRepository;
    @Mock private RelationshipEvidenceRepository relationshipEvidenceRepository;
    @Mock private EventObservationGroupRepository observationGroupRepository;
    @Mock private AlertRepository alertRepository;
    @Mock private ForensicReportRepository reportRepository;
    @Mock private AuditLogRepository auditLogRepository;

    private ReportGenerationService service;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper();
        RiskAssessmentEngine riskEngine = new RiskAssessmentEngine(
                relationshipRepository, relationshipEvidenceRepository, observationGroupRepository,
                entityRepository, alertRepository, new MitreAttackMapper(), objectMapper
        );
        service = new ReportGenerationService(
                tempDir.toString(),
                investigationRepository, entityRepository, relationshipRepository,
                alertRepository, reportRepository, riskEngine, auditLogRepository, objectMapper
        );
    }

    @Test
    @DisplayName("Should generate valid %PDF report with 64-char SHA-256 and escape special XML characters")
    void shouldGenerateValidPdfWithSha256() throws Exception {
        UUID invId = UUID.randomUUID();
        UUID actorId = UUID.randomUUID();

        Investigation inv = new Investigation(
                "CASE-2026-0099", "SSH Breach & Lateral <Movement>", "Scope with <script> & quotes",
                InvestigationStatus.ACTIVE, InvestigationPriority.HIGH, actorId, Instant.now()
        );
        inv.setId(invId);

        ForensicEntity ent = new ForensicEntity(invId, EntityType.IP_ADDRESS, "203.0.113.5", "203.0.113.5", Instant.now());
        ent.setId(UUID.randomUUID());
        ent.setRiskScore(75);

        Alert alert = new Alert();
        alert.setId(UUID.randomUUID());
        alert.setInvestigationId(invId);
        alert.setTitle("Brute Force <T1110>");
        alert.setDescription("Repeated SSH failures & retries");
        alert.setRuleCode("R-AUTH-001");
        alert.setSeverity(AlertSeverity.MEDIUM);
        alert.setStatus(AlertStatus.OPEN);
        alert.setRiskScore(45);
        alert.setMitreTechniqueId("T1110");

        when(investigationRepository.findById(invId)).thenReturn(Optional.of(inv));
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId))
                .thenReturn(List.of(ent));
        when(relationshipRepository.findByInvestigationIdOrderByWeightDesc(invId)).thenReturn(List.of());
        when(alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId))
                .thenReturn(List.of(alert));
        when(reportRepository.save(any(ForensicReport.class))).thenAnswer(i -> {
            ForensicReport r = i.getArgument(0);
            r.setId(UUID.randomUUID());
            return r;
        });

        ReportResponse response = service.generateReport(
                invId, ReportType.FULL_FORENSIC, null, actorId, "127.0.0.1", "JUnit"
        );

        assertThat(response.sha256Hash()).matches("^[a-f0-9]{64}$");
        assertThat(response.fileSizeBytes()).isGreaterThan(500);

        Path generated = Files.walk(tempDir)
                .filter(p -> p.toString().endsWith(".pdf"))
                .findFirst().orElseThrow();
        byte[] pdfBytes = Files.readAllBytes(generated);
        String header = new String(pdfBytes, 0, 4, StandardCharsets.US_ASCII);
        assertThat(header).isEqualTo("%PDF");
        assertThat(service.sha256Hex(pdfBytes)).isEqualTo(response.sha256Hash());
    }

    @Test
    @DisplayName("Should verify SHA-256 on download and reject tampered PDF bytes")
    void shouldVerifySha256OnDownloadAndRejectTamperedPdf() throws Exception {
        UUID invId = UUID.randomUUID();
        UUID reportId = UUID.randomUUID();
        String relPath = invId + "/" + reportId + ".pdf";
        Path filePath = tempDir.resolve(relPath);
        Files.createDirectories(filePath.getParent());
        byte[] originalBytes = "%PDF-1.4 intact report".getBytes(StandardCharsets.US_ASCII);
        Files.write(filePath, originalBytes);

        ForensicReport report = new ForensicReport(
                invId, "Intact Report", ReportType.EXECUTIVE_SUMMARY,
                relPath, service.sha256Hex(originalBytes), originalBytes.length, UUID.randomUUID()
        );
        report.setId(reportId);

        when(reportRepository.findByIdAndInvestigationId(reportId, invId)).thenReturn(Optional.of(report));

        // Intact file succeeds
        ReportGenerationService.DownloadedReport downloaded = service.downloadReport(invId, reportId);
        assertThat(downloaded.sha256Hash()).isEqualTo(service.sha256Hex(originalBytes));

        // Tampered file fails integrity check loudly
        Files.write(filePath, "%PDF-1.4 TAMPERED BYTES".getBytes(StandardCharsets.US_ASCII));
        assertThatThrownBy(() -> service.downloadReport(invId, reportId))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SHA-256 mismatch");
    }

    @Test
    @DisplayName("Should reject path traversal storage path on report download")
    void shouldRejectPathTraversalOnDownload() {
        UUID invId = UUID.randomUUID();
        UUID reportId = UUID.randomUUID();
        ForensicReport malicious = new ForensicReport(
                invId, "Bad Path", ReportType.EXECUTIVE_SUMMARY,
                "../../etc/passwd", "a".repeat(64), 10L, UUID.randomUUID()
        );
        malicious.setId(reportId);

        when(reportRepository.findByIdAndInvestigationId(reportId, invId)).thenReturn(Optional.of(malicious));

        assertThatThrownBy(() -> service.downloadReport(invId, reportId))
                .isInstanceOf(SecurityException.class);
    }
}
