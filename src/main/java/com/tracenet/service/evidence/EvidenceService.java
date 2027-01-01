package com.tracenet.service.evidence;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.DuplicateResourceException;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.evidence.dto.EvidenceResponse;
import com.tracenet.api.evidence.dto.ProcessingJobResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.parser.EvidenceFileTypeDetector;
import com.tracenet.service.storage.CasStorageService;
import com.tracenet.service.storage.StoredEvidence;
import jakarta.persistence.criteria.Predicate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.*;

@Service
public class EvidenceService {

    private static final long MAX_UPLOAD_BYTES = 500L * 1024 * 1024; // 500 MB cap

    private final InvestigationRepository investigationRepository;
    private final EvidenceRepository evidenceRepository;
    private final ProcessingJobRepository jobRepository;
    private final ForensicEventRepository eventRepository;
    private final CasStorageService casStorageService;
    private final ProcessingJobService processingJobService;
    private final EvidenceIngestionWorker ingestionWorker;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate transactionTemplate;
    private final EvidenceFileTypeDetector fileTypeDetector;

    public EvidenceService(
            InvestigationRepository investigationRepository,
            EvidenceRepository evidenceRepository,
            ProcessingJobRepository jobRepository,
            ForensicEventRepository eventRepository,
            CasStorageService casStorageService,
            ProcessingJobService processingJobService,
            EvidenceIngestionWorker ingestionWorker,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper,
            TransactionTemplate transactionTemplate
    ) {
        this(investigationRepository, evidenceRepository, jobRepository, eventRepository,
                casStorageService, processingJobService, ingestionWorker, auditLogRepository,
                objectMapper, transactionTemplate, new EvidenceFileTypeDetector());
    }

    @Autowired
    public EvidenceService(
            InvestigationRepository investigationRepository,
            EvidenceRepository evidenceRepository,
            ProcessingJobRepository jobRepository,
            ForensicEventRepository eventRepository,
            CasStorageService casStorageService,
            ProcessingJobService processingJobService,
            EvidenceIngestionWorker ingestionWorker,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper,
            TransactionTemplate transactionTemplate,
            EvidenceFileTypeDetector fileTypeDetector
    ) {
        this.investigationRepository = investigationRepository;
        this.evidenceRepository = evidenceRepository;
        this.jobRepository = jobRepository;
        this.eventRepository = eventRepository;
        this.casStorageService = casStorageService;
        this.processingJobService = processingJobService;
        this.ingestionWorker = ingestionWorker;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
        this.transactionTemplate = transactionTemplate;
        this.fileTypeDetector = fileTypeDetector;
    }

    /**
     * Intentionally NOT @Transactional: streaming file I/O and SHA-256 hashing run outside DB transactions.
     */
    public EvidenceResponse uploadEvidence(
            UUID investigationId,
            MultipartFile file,
            EvidenceFileType requestedFileType,
            String sourceAttribution,
            String description,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("Evidence file must not be empty");
        }
        if (file.getSize() > MAX_UPLOAD_BYTES) {
            throw new IllegalArgumentException("Evidence file exceeds maximum allowed size of 500 MB");
        }

        String originalFilename = sanitizeFilename(file.getOriginalFilename());
        String mimeType = StringUtils.hasText(file.getContentType())
                ? file.getContentType()
                : "application/octet-stream";

        StoredEvidence stored;
        try (InputStream is = file.getInputStream()) {
            stored = casStorageService.store(is, investigationId);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to store evidence file in CAS vault", ex);
        }

        EvidenceFileType fileType;
        try {
            if (requestedFileType != null) {
                fileTypeDetector.validateTextEvidence(stored.finalPath());
                fileType = requestedFileType;
            } else {
                fileType = fileTypeDetector.detect(stored.finalPath(), originalFilename, file.getContentType());
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to inspect uploaded evidence content", ex);
        }

        EvidenceResponse response = transactionTemplate.execute(status -> {
            if (evidenceRepository.existsByInvestigationIdAndSha256Hash(investigationId, stored.sha256Hash())) {
                throw new DuplicateResourceException(
                        "Evidence with SHA-256 " + stored.sha256Hash() + " already exists in this investigation"
                );
            }

            Evidence evidence = new Evidence(
                    investigationId,
                    originalFilename,
                    stored.sizeBytes(),
                    fileType,
                    mimeType,
                    stored.sha256Hash(),
                    stored.relativeCasPath(),
                    StringUtils.hasText(sourceAttribution) ? sourceAttribution.trim() : null,
                    StringUtils.hasText(description) ? description.trim() : null,
                    principal.getId()
            );
            evidence = evidenceRepository.save(evidence);

            ProcessingJob job = processingJobService.enqueue(evidence.getId(), investigationId);

            Map<String, Object> auditDetails = new LinkedHashMap<>();
            auditDetails.put("fileName", evidence.getFileName());
            auditDetails.put("fileSizeBytes", evidence.getFileSizeBytes());
            auditDetails.put("fileType", evidence.getFileType().name());
            auditDetails.put("sha256Hash", evidence.getSha256Hash());
            auditDetails.put("jobId", job.getId().toString());
            writeAuditLog(
                    principal.getId(),
                    investigationId,
                    "EVIDENCE_UPLOADED",
                    "EVIDENCE",
                    evidence.getId().toString(),
                    ipAddress,
                    userAgent,
                    auditDetails
            );

            return toEvidenceResponse(evidence, toJobResponse(job));
        });

        ingestionWorker.triggerAsync();
        return response;
    }

    @Transactional(readOnly = true)
    public PagedResponse<EvidenceResponse> listEvidence(UUID investigationId, int page, int size) {
        return listEvidence(investigationId, null, null, null, page, size);
    }

    @Transactional(readOnly = true)
    public PagedResponse<EvidenceResponse> listEvidence(
            UUID investigationId,
            EvidenceStatus statusFilter,
            EvidenceFileType fileTypeFilter,
            String search,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "uploadedAt"));

        Specification<Evidence> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (statusFilter != null) {
                predicates.add(cb.equal(root.get("status"), statusFilter));
            }
            if (fileTypeFilter != null) {
                predicates.add(cb.equal(root.get("fileType"), fileTypeFilter));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("fileName")), pattern),
                        cb.like(cb.lower(root.get("sha256Hash")), pattern),
                        cb.like(cb.lower(root.get("sourceAttribution")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<Evidence> result = evidenceRepository.findAll(spec, pageable);
        List<UUID> pageEvidenceIds = result.getContent().stream().map(Evidence::getId).toList();

        Map<UUID, ProcessingJobResponse> latestJobs = new HashMap<>();
        if (!pageEvidenceIds.isEmpty()) {
            for (ProcessingJob job : jobRepository.findByEvidenceIdInOrderByCreatedAtDesc(pageEvidenceIds)) {
                latestJobs.putIfAbsent(job.getEvidenceId(), toJobResponse(job));
            }
        }

        List<EvidenceResponse> items = result.getContent().stream()
                .map(ev -> toEvidenceResponse(ev, latestJobs.get(ev.getId())))
                .toList();

        return new PagedResponse<>(
                items,
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages(),
                result.isFirst(),
                result.isLast()
        );
    }

    public EvidenceResponse retryEvidenceProcessing(
            UUID investigationId,
            UUID evidenceId,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        EvidenceResponse response = transactionTemplate.execute(tx -> {
            Evidence evidence = evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId)
                    .orElseThrow(() -> new ResourceNotFoundException("Evidence not found: " + evidenceId));

            if (evidence.getStatus() == EvidenceStatus.UPLOADED || evidence.getStatus() == EvidenceStatus.PROCESSING) {
                throw new DuplicateResourceException("Evidence is already queued or processing");
            }
            if (evidence.getStatus() == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD) {
                throw new IllegalArgumentException("Cannot retry evidence whose physical CAS payload is missing");
            }

            Path casPath = casStorageService.resolveCasPath(evidence.getSha256Hash());
            if (!Files.exists(casPath, LinkOption.NOFOLLOW_LINKS)) {
                evidence.setStatus(EvidenceStatus.CORRUPTED_MISSING_PAYLOAD);
                evidence.setErrorMessage("Physical CAS blob missing before retry");
                evidenceRepository.save(evidence);
                throw new IllegalArgumentException("Cannot retry evidence whose physical CAS payload is missing");
            }

            evidence.setStatus(EvidenceStatus.UPLOADED);
            evidence.setErrorMessage(null);
            evidence = evidenceRepository.save(evidence);

            ProcessingJob job = processingJobService.enqueue(evidence.getId(), investigationId);

            Map<String, Object> details = new LinkedHashMap<>();
            details.put("fileName", evidence.getFileName());
            details.put("jobId", job.getId().toString());
            details.put("sha256Hash", evidence.getSha256Hash());
            writeAuditLog(
                    principal.getId(),
                    investigationId,
                    "EVIDENCE_RETRY_REQUESTED",
                    "EVIDENCE",
                    evidence.getId().toString(),
                    ipAddress,
                    userAgent,
                    details
            );

            return toEvidenceResponse(evidence, toJobResponse(job));
        });

        ingestionWorker.triggerAsync();
        return response;
    }

    @Transactional(readOnly = true)
    public EvidenceResponse getEvidence(UUID investigationId, UUID evidenceId) {
        Evidence evidence = evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Evidence not found: " + evidenceId));
        ProcessingJobResponse latestJob = jobRepository.findTopByEvidenceIdOrderByCreatedAtDesc(evidenceId)
                .map(this::toJobResponse)
                .orElse(null);
        return toEvidenceResponse(evidence, latestJob);
    }

    @Transactional(readOnly = true)
    public List<ProcessingJobResponse> listJobs(UUID investigationId, UUID evidenceId) {
        if (evidenceRepository.findByIdAndInvestigationId(evidenceId, investigationId).isEmpty()) {
            throw new ResourceNotFoundException("Evidence not found: " + evidenceId);
        }
        return jobRepository.findByEvidenceIdOrderByCreatedAtDesc(evidenceId).stream()
                .map(this::toJobResponse)
                .toList();
    }

    @Transactional(readOnly = true)
    public PagedResponse<ForensicEventResponse> listEvents(
            UUID investigationId,
            UUID evidenceId,
            EventCategory category,
            EventSeverity severity,
            String search,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 200);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "timestampUtc"));

        Specification<ForensicEvent> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (evidenceId != null) {
                predicates.add(cb.equal(root.get("evidenceId"), evidenceId));
            }
            if (category != null) {
                predicates.add(cb.equal(root.get("category"), category));
            }
            if (severity != null) {
                predicates.add(cb.equal(root.get("severity"), severity));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("rawPayload")), pattern),
                        cb.like(cb.lower(root.get("eventType")), pattern),
                        cb.like(cb.lower(root.get("sourceIp")), pattern),
                        cb.like(cb.lower(root.get("destinationIp")), pattern),
                        cb.like(cb.lower(root.get("username")), pattern),
                        cb.like(cb.lower(root.get("hostname")), pattern),
                        cb.like(cb.lower(root.get("domain")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<ForensicEvent> result = eventRepository.findAll(spec, pageable);
        List<ForensicEventResponse> items = result.getContent().stream()
                .map(this::toEventResponse)
                .toList();

        return new PagedResponse<>(
                items,
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages(),
                result.isFirst(),
                result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public ForensicEventResponse getEvent(UUID investigationId, UUID eventId) {
        ForensicEvent event = eventRepository.findByIdAndInvestigationId(eventId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Event not found: " + eventId));
        return toEventResponse(event);
    }

    private String sanitizeFilename(String rawFilename) {
        if (!StringUtils.hasText(rawFilename)) {
            return "evidence.log";
        }
        String name = rawFilename.replace('\\', '/');
        int lastSlash = name.lastIndexOf('/');
        if (lastSlash >= 0) {
            name = name.substring(lastSlash + 1);
        }
        return name.trim();
    }

    private EvidenceResponse toEvidenceResponse(Evidence ev, ProcessingJobResponse latestJob) {
        return new EvidenceResponse(
                ev.getId(),
                ev.getInvestigationId(),
                ev.getFileName(),
                ev.getFileSizeBytes(),
                ev.getFileType(),
                ev.getSha256Hash(),
                ev.getSourceAttribution(),
                ev.getDescription(),
                ev.getStatus(),
                ev.getErrorMessage(),
                ev.getUploadedById(),
                ev.getUploadedAt(),
                latestJob
        );
    }

    private ProcessingJobResponse toJobResponse(ProcessingJob job) {
        return new ProcessingJobResponse(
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
        );
    }

    private ForensicEventResponse toEventResponse(ForensicEvent ev) {
        return new ForensicEventResponse(
                ev.getId(),
                ev.getEvidenceId(),
                ev.getTimestampUtc(),
                ev.getEventType(),
                ev.getCategory(),
                ev.getSeverity(),
                ev.getOutcome(),
                ev.getSourceIp(),
                ev.getDestinationIp(),
                ev.getUsername(),
                ev.getHostname(),
                ev.getDomain(),
                ev.getAction(),
                ev.getParserName(),
                ev.getRawRecordNumber(),
                ev.getEventFingerprint(),
                ev.getRawPayload(),
                ev.getParsedAttributes()
        );
    }

    private void writeAuditLog(
            UUID userId,
            UUID investigationId,
            String action,
            String resourceType,
            String resourceId,
            String ipAddress,
            String userAgent,
            Map<String, Object> details
    ) {
        String json;
        try {
            json = objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
        auditLogRepository.save(new AuditLog(
                userId, investigationId, action, resourceType, resourceId, ipAddress, userAgent, json
        ));
    }
}
