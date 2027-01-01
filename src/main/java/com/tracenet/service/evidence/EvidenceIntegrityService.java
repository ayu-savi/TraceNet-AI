package com.tracenet.service.evidence;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.audit.dto.AuditLogResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.evidence.dto.EvidenceIntegrityResponse;
import com.tracenet.api.evidence.dto.EvidenceProvenanceResponse;
import com.tracenet.api.evidence.dto.ProcessingJobResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.evidence.ProcessingJobRepository;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import com.tracenet.service.audit.AuditLogService;
import com.tracenet.service.storage.CasStorageService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class EvidenceIntegrityService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceIntegrityService.class);

    private final EvidenceRepository evidenceRepository;
    private final ProcessingJobRepository jobRepository;
    private final ForensicEventRepository eventRepository;
    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final AuditLogService auditLogService;
    private final CasStorageService casStorageService;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate transactionTemplate;

    public EvidenceIntegrityService(
            EvidenceRepository evidenceRepository,
            ProcessingJobRepository jobRepository,
            ForensicEventRepository eventRepository,
            UserRepository userRepository,
            AuditLogRepository auditLogRepository,
            AuditLogService auditLogService,
            CasStorageService casStorageService,
            ObjectMapper objectMapper,
            TransactionTemplate transactionTemplate
    ) {
        this.evidenceRepository = evidenceRepository;
        this.jobRepository = jobRepository;
        this.eventRepository = eventRepository;
        this.userRepository = userRepository;
        this.auditLogRepository = auditLogRepository;
        this.auditLogService = auditLogService;
        this.casStorageService = casStorageService;
        this.objectMapper = objectMapper;
        this.transactionTemplate = transactionTemplate;
    }

    /**
     * Intentionally NOT @Transactional: SHA-256 disk hashing runs outside database transactions.
     */
    public EvidenceIntegrityResponse verifyIntegrity(
            UUID investigationId,
            UUID evidenceId,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        Evidence evidence = transactionTemplate.execute(status ->
                evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId)
                        .orElseThrow(() -> new ResourceNotFoundException("Evidence not found: " + evidenceId))
        );

        Instant verifiedAt = Instant.now();
        String expected = evidence.getSha256Hash();
        Path casPath;
        try {
            casPath = casStorageService.resolveCasPath(expected);
            casStorageService.rejectSymbolicLink(casPath);
        } catch (SecurityException | IOException ex) {
            log.error("Security check failed verifying evidence {}", evidenceId, ex);
            recordVerificationAudit(principal, investigationId, evidence, "EVIDENCE_INTEGRITY_FAILED",
                    "SECURITY_ERROR", expected, null, ex.getMessage(), ipAddress, userAgent);
            return new EvidenceIntegrityResponse(
                    evidence.getId(), investigationId, evidence.getFileName(), "SECURITY_ERROR", false,
                    expected, null, null, false, evidence.getStoragePath(),
                    "CAS path security validation failed", verifiedAt
            );
        }

        if (!Files.exists(casPath, LinkOption.NOFOLLOW_LINKS)) {
            transactionTemplate.executeWithoutResult(status -> {
                evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId).ifPresent(ev -> {
                    ev.setStatus(EvidenceStatus.CORRUPTED_MISSING_PAYLOAD);
                    ev.setErrorMessage("Physical CAS blob missing during integrity check");
                    evidenceRepository.save(ev);
                });
            });
            recordVerificationAudit(principal, investigationId, evidence, "EVIDENCE_INTEGRITY_FAILED",
                    "MISSING", expected, null, "Physical CAS blob missing from vault", ipAddress, userAgent);
            return new EvidenceIntegrityResponse(
                    evidence.getId(), investigationId, evidence.getFileName(), "MISSING", false,
                    expected, null, null, false, evidence.getStoragePath(),
                    "Physical evidence file is missing from CAS vault", verifiedAt
            );
        }

        String actual;
        long diskSize;
        boolean readOnly;
        try {
            actual = casStorageService.computeSha256(casPath);
            diskSize = Files.size(casPath);
            readOnly = !Files.isWritable(casPath);
        } catch (IOException ex) {
            log.error("I/O error verifying evidence {}", evidenceId, ex);
            recordVerificationAudit(principal, investigationId, evidence, "EVIDENCE_INTEGRITY_FAILED",
                    "IO_ERROR", expected, null, ex.getMessage(), ipAddress, userAgent);
            return new EvidenceIntegrityResponse(
                    evidence.getId(), investigationId, evidence.getFileName(), "IO_ERROR", false,
                    expected, null, null, false, evidence.getStoragePath(),
                    "Failed to read physical evidence file for hashing", verifiedAt
            );
        }

        boolean matched = actual.equalsIgnoreCase(expected);
        String resultStatus = matched ? "VERIFIED" : "MISMATCH";
        String auditAction = matched ? "EVIDENCE_INTEGRITY_VERIFIED" : "EVIDENCE_INTEGRITY_FAILED";
        String message = matched
                ? "SHA-256 checksum matches immutable database record"
                : "SHA-256 mismatch detected between CAS blob and recorded hash";

        recordVerificationAudit(principal, investigationId, evidence, auditAction,
                resultStatus, expected, actual, message, ipAddress, userAgent);

        return new EvidenceIntegrityResponse(
                evidence.getId(),
                investigationId,
                evidence.getFileName(),
                resultStatus,
                matched,
                expected,
                actual,
                diskSize,
                readOnly,
                evidence.getStoragePath(),
                message,
                verifiedAt
        );
    }

    public DownloadedEvidence prepareDownload(
            UUID investigationId,
            UUID evidenceId,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        Evidence evidence = transactionTemplate.execute(status ->
                evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId)
                        .orElseThrow(() -> new ResourceNotFoundException("Evidence not found: " + evidenceId))
        );

        Path casPath = casStorageService.resolveCasPath(evidence.getSha256Hash());
        try {
            casStorageService.rejectSymbolicLink(casPath);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to validate evidence file path", ex);
        }
        if (!Files.exists(casPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new ResourceNotFoundException("Physical evidence file missing from CAS vault");
        }

        String safeFileName = sanitizeDownloadFilename(evidence.getFileName());
        transactionTemplate.executeWithoutResult(status -> {
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("fileName", evidence.getFileName());
            details.put("sha256Hash", evidence.getSha256Hash());
            auditLogRepository.save(new AuditLog(
                    principal.getId(),
                    investigationId,
                    "EVIDENCE_DOWNLOADED",
                    "EVIDENCE",
                    evidence.getId().toString(),
                    ipAddress,
                    userAgent,
                    serialize(details)
            ));
        });

        return new DownloadedEvidence(
                new FileSystemResource(casPath),
                safeFileName,
                evidence.getSha256Hash(),
                evidence.getFileSizeBytes()
        );
    }

    @Transactional(readOnly = true)
    public EvidenceProvenanceResponse getProvenance(UUID investigationId, UUID evidenceId) {
        Evidence evidence = evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Evidence not found: " + evidenceId));

        String uploaderUsername = userRepository.findById(evidence.getUploadedById())
                .map(User::getUsername)
                .orElse("unknown");

        ProcessingJobResponse latestJob = jobRepository.findTopByEvidenceIdOrderByCreatedAtDesc(evidenceId)
                .map(job -> new ProcessingJobResponse(
                        job.getId(),
                        job.getEvidenceId(),
                        job.getStage(),
                        job.getStatus(),
                        job.getProgressPercent(),
                        job.getRecordsProcessed(),
                        job.getRecordsFailed(),
                        job.getRetryCount(),
                        job.getMaxRetries(),
                        job.getErrorMessage(),
                        job.getStartedAt(),
                        job.getCompletedAt()
                ))
                .orElse(null);

        long eventCount = eventRepository.countByEvidenceId(evidenceId);
        List<AuditLogResponse> auditEntries = auditLogService.listRecentForResource(investigationId, evidenceId.toString());

        return new EvidenceProvenanceResponse(
                evidence.getId(),
                evidence.getInvestigationId(),
                evidence.getFileName(),
                evidence.getFileSizeBytes(),
                evidence.getFileType(),
                evidence.getMimeType(),
                evidence.getSha256Hash(),
                evidence.getStoragePath(),
                evidence.getSourceAttribution(),
                evidence.getDescription(),
                evidence.getStatus(),
                evidence.getUploadedById(),
                uploaderUsername,
                evidence.getUploadedAt(),
                eventCount,
                latestJob,
                auditEntries
        );
    }

    private void recordVerificationAudit(
            UserPrincipal principal,
            UUID investigationId,
            Evidence evidence,
            String action,
            String resultStatus,
            String expectedSha256,
            String actualSha256,
            String message,
            String ipAddress,
            String userAgent
    ) {
        transactionTemplate.executeWithoutResult(status -> {
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("fileName", evidence.getFileName());
            details.put("verificationStatus", resultStatus);
            details.put("expectedSha256", expectedSha256);
            details.put("actualSha256", actualSha256);
            details.put("message", message);
            auditLogRepository.save(new AuditLog(
                    principal.getId(),
                    investigationId,
                    action,
                    "EVIDENCE",
                    evidence.getId().toString(),
                    ipAddress,
                    userAgent,
                    serialize(details)
            ));
        });
    }

    private String sanitizeDownloadFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            return "evidence.bin";
        }
        String cleaned = raw.replaceAll("[\\r\\n\"\\\\/]+", "_").trim();
        return cleaned.isEmpty() ? "evidence.bin" : cleaned;
    }

    private String serialize(Map<String, Object> details) {
        try {
            return objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
    }

    public record DownloadedEvidence(
            Resource resource,
            String fileName,
            String sha256Hash,
            long fileSizeBytes
    ) {}
}
