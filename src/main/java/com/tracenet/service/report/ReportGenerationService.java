package com.tracenet.service.report;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.report.dto.ReportResponse;
import com.tracenet.domain.ai.AiHypothesis;
import com.tracenet.domain.ai.AiHypothesisRepository;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.report.ForensicReport;
import com.tracenet.domain.report.ForensicReportRepository;
import com.tracenet.domain.report.ReportType;
import com.tracenet.domain.threatintel.ThreatIndicator;
import com.tracenet.domain.threatintel.ThreatIndicatorRepository;
import com.tracenet.domain.threatintel.ThreatIntelEnrichment;
import com.tracenet.domain.threatintel.ThreatIntelEnrichmentRepository;
import com.tracenet.service.threat.RiskAssessmentEngine;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.xhtmlrenderer.pdf.ITextRenderer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;

@Service
public class ReportGenerationService {

    public record DownloadedReport(
            String fileName,
            String sha256Hash,
            byte[] content
    ) {}

    private final Path reportsRoot;
    private final InvestigationRepository investigationRepository;
    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final AlertRepository alertRepository;
    private final ForensicReportRepository reportRepository;
    private final RiskAssessmentEngine riskEngine;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    private EvidenceRepository evidenceRepository;
    private ThreatIndicatorRepository indicatorRepository;
    private ThreatIntelEnrichmentRepository enrichmentRepository;
    private AiHypothesisRepository hypothesisRepository;

    @Autowired(required = false)
    public void setExtendedRepositories(
            EvidenceRepository evidenceRepository,
            ThreatIndicatorRepository indicatorRepository,
            ThreatIntelEnrichmentRepository enrichmentRepository,
            AiHypothesisRepository hypothesisRepository
    ) {
        this.evidenceRepository = evidenceRepository;
        this.indicatorRepository = indicatorRepository;
        this.enrichmentRepository = enrichmentRepository;
        this.hypothesisRepository = hypothesisRepository;
    }

    public ReportGenerationService(
            @Value("${tracenet.storage.reports-root:./data/reports}") String reportsRootPath,
            InvestigationRepository investigationRepository,
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            AlertRepository alertRepository,
            ForensicReportRepository reportRepository,
            RiskAssessmentEngine riskEngine,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.reportsRoot = initRoot(reportsRootPath);
        this.investigationRepository = investigationRepository;
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.alertRepository = alertRepository;
        this.reportRepository = reportRepository;
        this.riskEngine = riskEngine;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ReportResponse generateReport(
            UUID investigationId,
            ReportType reportType,
            String customTitle,
            UUID actorUserId,
            String ipAddress,
            String userAgent
    ) {
        Investigation inv = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        ReportType effectiveType = reportType != null ? reportType : ReportType.EXECUTIVE_SUMMARY;
        String title = customTitle != null && !customTitle.isBlank()
                ? customTitle.trim()
                : inv.getReferenceCode() + " — " + effectiveType.name().replace('_', ' ') + " Report";

        List<ForensicEntity> entities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        List<EntityRelationship> relationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId);
        List<Alert> alerts = alertRepository
                .findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId);

        List<Evidence> evidenceList = evidenceRepository != null
                ? evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(investigationId)
                : List.of();
        List<ThreatIndicator> indicators = indicatorRepository != null
                ? indicatorRepository.findByInvestigationId(investigationId)
                : List.of();
        Map<UUID, List<ThreatIntelEnrichment>> enrichmentsByInd = enrichmentRepository != null
                ? enrichmentRepository.findByInvestigationId(investigationId).stream()
                        .collect(java.util.stream.Collectors.groupingBy(ThreatIntelEnrichment::getIndicatorId))
                : Map.of();
        List<AiHypothesis> hypotheses = hypothesisRepository != null
                ? hypothesisRepository.findByInvestigationIdOrderByCreatedAtDesc(investigationId)
                : List.of();

        // Use shared incident-scoped risk calculation (excludes DISMISSED alerts) for parity with threat summary
        RiskAssessmentEngine.IncidentRiskSummary riskSummary = riskEngine.calculateIncidentScopedRisk(alerts);
        int overallRisk = riskSummary.riskScore();

        String xhtml = buildXhtml(inv, title, effectiveType, overallRisk, entities, relationships, alerts,
                evidenceList, indicators, enrichmentsByInd, hypotheses);
        byte[] pdfBytes = renderPdf(xhtml);
        String sha256 = sha256Hex(pdfBytes);

        UUID fileId = UUID.randomUUID();
        String relativePath = investigationId + "/" + fileId + ".pdf";
        Path targetPath = resolveSafePath(relativePath);
        try {
            Files.createDirectories(targetPath.getParent());
            Files.write(targetPath, pdfBytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to persist generated PDF report", ex);
        }

        ForensicReport report = reportRepository.save(new ForensicReport(
                investigationId, title, effectiveType, relativePath, sha256, pdfBytes.length, actorUserId
        ));

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("reportId", report.getId().toString());
        auditDetails.put("reportType", effectiveType.name());
        auditDetails.put("sha256Hash", sha256);
        auditDetails.put("fileSizeBytes", pdfBytes.length);
        auditLogRepository.save(new AuditLog(
                actorUserId, investigationId, "FORENSIC_REPORT_GENERATED",
                "REPORT", report.getId().toString(), ipAddress, userAgent, toJson(auditDetails)
        ));

        return toResponse(report);
    }

    @Transactional(readOnly = true)
    public List<ReportResponse> listReports(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        return reportRepository.findByInvestigationIdOrderByGeneratedAtDesc(investigationId).stream()
                .map(this::toResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public DownloadedReport downloadReport(UUID investigationId, UUID reportId) {
        ForensicReport report = reportRepository.findByIdAndInvestigationId(reportId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Report not found: " + reportId));
        Path path = resolveSafePath(report.getStoragePath());
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Symbolic link report artifact rejected");
        }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw new ResourceNotFoundException("Report PDF file missing from storage: " + reportId);
        }
        try {
            Path realPath = path.toRealPath(LinkOption.NOFOLLOW_LINKS);
            if (!realPath.startsWith(reportsRoot)) {
                throw new SecurityException("Report path traversal rejected");
            }
            byte[] content = Files.readAllBytes(realPath);
            String computedSha256 = sha256Hex(content);
            if (!computedSha256.equalsIgnoreCase(report.getSha256Hash())) {
                throw new IllegalStateException("Report integrity check failed: stored SHA-256 mismatch");
            }
            String safeFileName = report.getTitle().replaceAll("[^A-Za-z0-9._\\-]", "_") + ".pdf";
            return new DownloadedReport(safeFileName, report.getSha256Hash(), content);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to read report PDF file", ex);
        }
    }

    byte[] renderPdf(String xhtml) {
        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            ITextRenderer renderer = new ITextRenderer();
            renderer.setDocumentFromString(xhtml);
            renderer.layout();
            renderer.createPDF(out);
            return out.toByteArray();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to render forensic PDF report", ex);
        }
    }

    String buildXhtml(
            Investigation inv,
            String title,
            ReportType type,
            int overallRisk,
            List<ForensicEntity> entities,
            List<EntityRelationship> relationships,
            List<Alert> alerts
    ) {
        return buildXhtml(inv, title, type, overallRisk, entities, relationships, alerts,
                List.of(), List.of(), Map.of(), List.of());
    }

    String buildXhtml(
            Investigation inv,
            String title,
            ReportType type,
            int overallRisk,
            List<ForensicEntity> entities,
            List<EntityRelationship> relationships,
            List<Alert> alerts,
            List<Evidence> evidenceList,
            List<ThreatIndicator> indicators,
            Map<UUID, List<ThreatIntelEnrichment>> enrichmentsByInd,
            List<AiHypothesis> hypotheses
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" ")
                .append("\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n")
                .append("<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><meta charset=\"UTF-8\"/>")
                .append("<style type=\"text/css\">")
                .append("body { font-family: Helvetica, Arial, sans-serif; color: #0f172a; font-size: 10pt; margin: 24px; }")
                .append("h1 { color: #0f172a; border-bottom: 3px solid #f59e0b; padding-bottom: 6px; font-size: 18pt; }")
                .append("h2 { color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 18px; font-size: 12pt; }")
                .append("table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 8.5pt; }")
                .append("th { background-color: #0f172a; color: #f8fafc; padding: 6px; text-align: left; }")
                .append("td { border: 1px solid #cbd5e1; padding: 5px; vertical-align: top; }")
                .append(".badge { font-weight: bold; color: #b45309; }")
                .append(".meta { background-color: #f8fafc; padding: 10px; border: 1px solid #e2e8f0; margin-top: 10px; }")
                .append("</style></head><body>");

        sb.append("<h1>TraceNet AI — ").append(esc(title)).append("</h1>");
        sb.append("<div class=\"meta\">")
                .append("<strong>Case Reference:</strong> ").append(esc(inv.getReferenceCode())).append("<br/>")
                .append("<strong>Report Type:</strong> ").append(esc(type.name())).append("<br/>")
                .append("<strong>Case Status:</strong> ").append(esc(inv.getStatus().name()))
                .append(" | <strong>Priority:</strong> ").append(esc(inv.getPriority().name())).append("<br/>")
                .append("<strong>Heuristic Risk Score:</strong> <span class=\"badge\">")
                .append(overallRisk).append(" / 100</span> (").append(esc(riskEngine.scoreToSeverity(overallRisk).name())).append(")<br/>")
                .append("<strong>Generated (UTC):</strong> ").append(esc(Instant.now().toString()))
                .append("</div>");

        if (inv.getDescription() != null && !inv.getDescription().isBlank()) {
            sb.append("<h2>Investigation Scope</h2><p>").append(esc(inv.getDescription())).append("</p>");
        }

        // Unresolved Warnings (never silently omit significant caveats)
        List<String> warnings = new ArrayList<>();
        long failedEvidence = evidenceList.stream()
                .filter(ev -> ev.getStatus() == EvidenceStatus.FAILED || ev.getStatus() == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD)
                .count();
        if (failedEvidence > 0) warnings.add(failedEvidence + " evidence artifact(s) failed ingestion or have missing payloads.");
        long openHighCrit = alerts.stream()
                .filter(a -> a.getStatus() == AlertStatus.OPEN
                        && (a.getSeverity() == AlertSeverity.CRITICAL || a.getSeverity() == AlertSeverity.HIGH))
                .count();
        if (openHighCrit > 0) warnings.add(openHighCrit + " HIGH/CRITICAL alert(s) remain OPEN and unreviewed.");
        long conflicts = indicators.stream().filter(ThreatIndicator::isHasProviderConflict).count();
        if (conflicts > 0) warnings.add(conflicts + " indicator(s) have conflicting external threat intelligence verdicts.");
        if (!warnings.isEmpty()) {
            sb.append("<h2>Unresolved Warnings</h2><div class=\"meta\">");
            for (String w : warnings) {
                sb.append("<span class=\"badge\">WARNING:</span> ").append(esc(w)).append("<br/>");
            }
            sb.append("</div>");
        }

        // Evidence Artifacts & SHA-256 Chain of Custody (OBSERVED)
        if (!evidenceList.isEmpty()) {
            sb.append("<h2>Evidence Provenance — OBSERVED (").append(evidenceList.size()).append(")</h2>");
            sb.append("<table><tr><th>Filename</th><th>Type</th><th>Status</th><th>SHA-256 Checksum</th></tr>");
            for (Evidence ev : evidenceList) {
                sb.append("<tr>")
                        .append("<td>").append(esc(ev.getFileName())).append("</td>")
                        .append("<td>").append(esc(ev.getFileType().name())).append("</td>")
                        .append("<td>").append(esc(ev.getStatus().name())).append("</td>")
                        .append("<td><code>").append(esc(ev.getSha256Hash())).append("</code></td>")
                        .append("</tr>");
            }
            sb.append("</table>");
        }

        sb.append("<h2>Threat Alerts &amp; MITRE ATT&amp;CK Findings (").append(alerts.size()).append(")</h2>");
        if (alerts.isEmpty()) {
            sb.append("<p>No threat alerts recorded for this investigation.</p>");
        } else {
            sb.append("<table><tr><th>Rule</th><th>MITRE</th><th>Severity</th><th>Score</th><th>Status</th><th>Finding</th></tr>");
            for (Alert a : alerts) {
                sb.append("<tr>")
                        .append("<td>").append(esc(a.getRuleCode())).append("</td>")
                        .append("<td>").append(esc(a.getMitreTechniqueId() != null ? a.getMitreTechniqueId() : "—")).append("</td>")
                        .append("<td>").append(esc(a.getSeverity().name())).append("</td>")
                        .append("<td>").append(a.getRiskScore()).append("</td>")
                        .append("<td>").append(esc(a.getStatus().name())).append("</td>")
                        .append("<td>").append(esc(a.getTitle())).append(": ").append(esc(a.getDescription())).append("</td>")
                        .append("</tr>");
            }
            sb.append("</table>");
        }

        sb.append("<h2>Key Extracted Entities (").append(Math.min(entities.size(), 30)).append(" of ").append(entities.size()).append(")</h2>");
        if (entities.isEmpty()) {
            sb.append("<p>No entities extracted yet.</p>");
        } else {
            sb.append("<table><tr><th>Type</th><th>Normalized Value</th><th>Occurrences</th><th>Risk</th></tr>");
            for (ForensicEntity e : entities.stream().limit(30).toList()) {
                sb.append("<tr>")
                        .append("<td>").append(esc(e.getEntityType().name())).append("</td>")
                        .append("<td>").append(esc(e.getNormalizedValue())).append("</td>")
                        .append("<td>").append(e.getOccurrenceCount()).append("</td>")
                        .append("<td>").append(e.getRiskScore()).append("</td>")
                        .append("</tr>");
            }
            sb.append("</table>");
        }

        if (type == ReportType.FULL_FORENSIC) {
            sb.append("<h2>Correlated Relationships (").append(Math.min(relationships.size(), 40)).append(")</h2>");
            if (relationships.isEmpty()) {
                sb.append("<p>No correlated relationships recorded.</p>");
            } else {
                sb.append("<table><tr><th>Rule</th><th>Type</th><th>Events</th><th>Explanation</th></tr>");
                for (EntityRelationship r : relationships.stream().limit(40).toList()) {
                    sb.append("<tr>")
                            .append("<td>").append(esc(r.getRuleCode() != null ? r.getRuleCode() : "—")).append("</td>")
                            .append("<td>").append(esc(r.getRelationshipType().name())).append("</td>")
                            .append("<td>").append(r.getSupportingEventCount()).append("</td>")
                            .append("<td>").append(esc(r.getExplanation())).append("</td>")
                            .append("</tr>");
                }
                sb.append("</table>");
            }
        }

        if (!indicators.isEmpty()) {
            sb.append("<h2>External Threat Intelligence Context — EXTERNAL_INTELLIGENCE (").append(indicators.size()).append(")</h2>");
            sb.append("<p>External reputation records are advisory and distinct from local OBSERVED evidence. Non-public indicators are excluded from external lookups by default.</p>");
            sb.append("<table><tr><th>Indicator</th><th>Type</th><th>Scope</th><th>Verdict</th><th>Providers</th></tr>");
            for (ThreatIndicator ind : indicators.stream().limit(30).toList()) {
                List<ThreatIntelEnrichment> enrs = enrichmentsByInd.getOrDefault(ind.getId(), List.of());
                String providers = enrs.isEmpty() ? "—"
                        : String.join(", ", enrs.stream().map(ThreatIntelEnrichment::getProviderName).distinct().toList());
                sb.append("<tr>")
                        .append("<td>").append(esc(ind.getNormalizedValue())).append("</td>")
                        .append("<td>").append(esc(ind.getIndicatorType().name())).append("</td>")
                        .append("<td>").append(esc(ind.getIpScope().name())).append("</td>")
                        .append("<td>").append(esc(ind.getAggregateVerdict().name()))
                        .append(ind.isHasProviderConflict() ? " (CONFLICT)" : "").append("</td>")
                        .append("<td>").append(esc(providers)).append("</td>")
                        .append("</tr>");
            }
            sb.append("</table>");
        }

        if (!hypotheses.isEmpty()) {
            sb.append("<h2>AI Investigation Hypotheses — Advisory / Review Status (").append(hypotheses.size()).append(")</h2>");
            sb.append("<table><tr><th>Title</th><th>Status</th><th>Epistemic Label</th><th>Analyst Notes</th></tr>");
            for (AiHypothesis h : hypotheses) {
                sb.append("<tr>")
                        .append("<td>").append(esc(h.getTitle())).append("</td>")
                        .append("<td>").append(esc(h.getStatus().name())).append("</td>")
                        .append("<td>").append(esc(h.getEpistemicClassification().name())).append("</td>")
                        .append("<td>").append(esc(h.getAnalystNotes() != null ? h.getAnalystNotes() : "Pending analyst verification")).append("</td>")
                        .append("</tr>");
            }
            sb.append("</table>");
        }

        sb.append("<h2>Integrity &amp; Methodology Notice</h2>")
                .append("<p>Risk scores are heuristic, incident-scoped indicators (per-rule caps, observation-group duplicate damping, and causal pivot bonuses) excluding DISMISSED alerts. They are investigative aids and not confirmed threat verdicts. Verify PDF integrity against the <code>X-Content-SHA256</code> response header and database record.</p>");
        sb.append("</body></html>");
        return sb.toString();
    }

    String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    private String esc(String raw) {
        if (raw == null) return "";
        return raw.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private Path resolveSafePath(String relative) {
        if (relative == null || relative.isBlank() || relative.contains("..")) {
            throw new SecurityException("Invalid report storage path rejected");
        }
        Path candidate = reportsRoot.resolve(relative).normalize().toAbsolutePath();
        if (!candidate.startsWith(reportsRoot)) {
            throw new SecurityException("Report path traversal rejected");
        }
        return candidate;
    }

    private Path initRoot(String path) {
        try {
            Path root = Paths.get(path).normalize().toAbsolutePath();
            Files.createDirectories(root);
            return root.toRealPath(LinkOption.NOFOLLOW_LINKS);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to initialize reports directory: " + path, ex);
        }
    }

    private ReportResponse toResponse(ForensicReport r) {
        return new ReportResponse(
                r.getId(), r.getInvestigationId(), r.getTitle(), r.getReportType(),
                r.getSha256Hash(), r.getFileSizeBytes(), r.getGeneratedById(), r.getGeneratedAt()
        );
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
