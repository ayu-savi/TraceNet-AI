package com.tracenet.service.evidence;

import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.parser.EvidenceParser;
import com.tracenet.service.parser.ParseContext;
import com.tracenet.service.parser.ParseStats;
import com.tracenet.service.parser.ParsedEventRecord;
import com.tracenet.service.parser.ParserRegistry;
import com.tracenet.service.storage.CasStorageService;
import com.tracenet.service.threatintel.ThreatIntelEnrichmentService;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class EvidenceIngestionWorker {

    private static final Logger log = LoggerFactory.getLogger(EvidenceIngestionWorker.class);
    static final int BATCH_SIZE = 500;
    private static final Duration JOB_LEASE_TIMEOUT = Duration.ofMinutes(5);

    private final ProcessingJobService processingJobService;
    private final EvidenceRepository evidenceRepository;
    private final ForensicEventRepository eventRepository;
    private final CasStorageService casStorageService;
    private final ParserRegistry parserRegistry;
    private final String workerId;
    private final ExecutorService executor;
    private volatile ThreatIntelEnrichmentService threatIntelEnrichmentService;

    @Autowired(required = false)
    public void setThreatIntelEnrichmentService(ThreatIntelEnrichmentService threatIntelEnrichmentService) {
        this.threatIntelEnrichmentService = threatIntelEnrichmentService;
    }

    public EvidenceIngestionWorker(
            ProcessingJobService processingJobService,
            EvidenceRepository evidenceRepository,
            ForensicEventRepository eventRepository,
            CasStorageService casStorageService,
            ParserRegistry parserRegistry
    ) {
        this.processingJobService = processingJobService;
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.casStorageService = casStorageService;
        this.parserRegistry = parserRegistry;
        this.workerId = "worker-" + UUID.randomUUID().toString().substring(0, 8);
        this.executor = Executors.newFixedThreadPool(4);
    }

    public void triggerAsync() {
        executor.submit(this::drainNextJob);
    }

    @Scheduled(fixedDelay = 10_000)
    public void pollPendingJobs() {
        drainNextJob();
    }

    @Scheduled(fixedDelay = 60_000)
    public void reapStalledJobs() {
        processingJobService.reapStalledJobs(JOB_LEASE_TIMEOUT);
    }

    public void drainNextJob() {
        Optional<ProcessingJob> claimed = processingJobService.claimNextJob(workerId, JOB_LEASE_TIMEOUT);
        claimed.ifPresent(job -> processJob(job, workerId));
    }

    public void processJob(ProcessingJob job, String ownerWorkerId) {
        Optional<Evidence> optEvidence = evidenceRepository.findById(job.getEvidenceId());
        if (optEvidence.isEmpty()) {
            processingJobService.failJob(job.getId(), "Evidence record not found: " + job.getEvidenceId());
            return;
        }

        Evidence evidence = optEvidence.get();
        evidence.setStatus(EvidenceStatus.PROCESSING);
        evidence.setErrorMessage(null);
        evidenceRepository.save(evidence);

        AtomicInteger recordsProcessed = new AtomicInteger(0);
        AtomicInteger recordsFailedDuringFlush = new AtomicInteger(0);

        try {
            Path casPath = casStorageService.resolveCasPath(evidence.getSha256Hash());
            casStorageService.rejectSymbolicLink(casPath);
            if (!Files.exists(casPath, LinkOption.NOFOLLOW_LINKS)) {
                evidence.setStatus(EvidenceStatus.CORRUPTED_MISSING_PAYLOAD);
                evidence.setErrorMessage("Physical CAS blob missing: " + casPath);
                evidenceRepository.save(evidence);
                processingJobService.failJob(job.getId(), "Physical CAS blob missing: " + casPath);
                return;
            }

            long totalBytes = Math.max(1L, Files.size(casPath));
            EvidenceParser parser = parserRegistry.getParser(evidence.getFileType());
            ParseContext context = new ParseContext(
                    evidence.getInvestigationId(),
                    evidence.getId(),
                    evidence.getSha256Hash()
            );

            processingJobService.heartbeat(job.getId(), ownerWorkerId, JobStage.PARSING, 5, 0, 0);

            List<ParsedEventRecord> buffer = new ArrayList<>(BATCH_SIZE);
            AtomicLong bytesReadRef = new AtomicLong(0L);
            ParseStats stats;

            try (InputStream raw = Files.newInputStream(casPath, LinkOption.NOFOLLOW_LINKS);
                 CountingInputStream counting = new CountingInputStream(raw, bytesReadRef)) {
                stats = parser.parseStreaming(context, counting, record -> {
                    buffer.add(record);
                    if (buffer.size() >= BATCH_SIZE) {
                        int insertedOrExisting = flushBatch(evidence, buffer);
                        buffer.clear();
                        recordsProcessed.addAndGet(insertedOrExisting);
                        int progress = Math.min(95, 10 + (int) ((bytesReadRef.get() * 85L) / totalBytes));
                        processingJobService.heartbeat(
                                job.getId(),
                                ownerWorkerId,
                                JobStage.EXTRACTING,
                                progress,
                                recordsProcessed.get(),
                                recordsFailedDuringFlush.get()
                        );
                    }
                });
            }

            if (!buffer.isEmpty()) {
                recordsProcessed.addAndGet(flushBatch(evidence, buffer));
                buffer.clear();
            }

            int totalFailed = (int) stats.recordsFailed() + recordsFailedDuringFlush.get();
            evidence.setStatus(EvidenceStatus.ANALYZED);
            evidence.setErrorMessage(null);
            evidenceRepository.save(evidence);

            processingJobService.completeJob(job.getId(), ownerWorkerId, recordsProcessed.get(), totalFailed);
            log.info("Processed evidence {} in single pass ({} parsed, {} skipped/malformed, {} header lines)",
                    evidence.getId(), recordsProcessed.get(), totalFailed, stats.headerLinesSkipped());

            ThreatIntelEnrichmentService intel = this.threatIntelEnrichmentService;
            if (intel != null && recordsProcessed.get() > 0) {
                UUID invId = evidence.getInvestigationId();
                executor.submit(() -> intel.triggerAutoEnrichmentIfEnabled(invId));
            }
        } catch (Exception ex) {
            log.error("Evidence ingestion failed for job {} / evidence {}", job.getId(), evidence.getId(), ex);
            ProcessingJob updatedJob = processingJobService.failJob(job.getId(), ex.getMessage());
            if (updatedJob.getStatus() == JobStatus.PENDING) {
                evidence.setStatus(EvidenceStatus.UPLOADED);
                evidence.setErrorMessage("Attempt " + updatedJob.getRetryCount() + "/"
                        + updatedJob.getMaxRetries() + " failed; queued for retry: " + ex.getMessage());
            } else {
                evidence.setStatus(EvidenceStatus.FAILED);
                evidence.setErrorMessage(ex.getMessage());
            }
            evidenceRepository.save(evidence);
        }
    }

    /**
     * Bulk-deduplicates a batch against existing event fingerprints in a single SELECT query,
     * eliminating per-row N+1 existence checks.
     */
    private int flushBatch(Evidence evidence, List<ParsedEventRecord> records) {
        if (records.isEmpty()) {
            return 0;
        }
        List<String> batchFingerprints = records.stream()
                .map(ParsedEventRecord::eventFingerprint)
                .toList();

        Set<String> existing = eventRepository.findExistingFingerprints(batchFingerprints);
        if (existing == null) {
            existing = Collections.emptySet();
        }
        Set<String> seenInBatch = new HashSet<>(records.size() * 2);
        List<ForensicEvent> toInsert = new ArrayList<>(records.size());

        for (ParsedEventRecord record : records) {
            String fp = record.eventFingerprint();
            if (!existing.contains(fp) && seenInBatch.add(fp)) {
                toInsert.add(toEntity(evidence, record));
            }
        }

        if (!toInsert.isEmpty()) {
            eventRepository.saveAll(toInsert);
        }
        return records.size();
    }

    private ForensicEvent toEntity(Evidence evidence, ParsedEventRecord record) {
        ForensicEvent entity = new ForensicEvent();
        entity.setInvestigationId(evidence.getInvestigationId());
        entity.setEvidenceId(evidence.getId());
        entity.setRawRecordLocatorType(record.locatorType());
        entity.setRawRecordLocatorValue(record.locatorValue());
        entity.setRawRecordNumber(record.locatorValue());
        entity.setParserName(record.parserName());
        entity.setParserVersion(record.parserVersion());
        entity.setEventFingerprint(record.eventFingerprint());
        entity.setTimestampUtc(record.timestampUtc());
        entity.setTimestampOriginal(record.timestampOriginal());
        entity.setTimestampInferred(record.timestampInferred());
        entity.setEventType(record.eventType());
        entity.setCategory(record.category());
        entity.setSeverity(record.severity());
        entity.setSourceIp(record.sourceIp());
        entity.setDestinationIp(record.destinationIp());
        entity.setUsername(record.username());
        entity.setHostname(record.hostname());
        entity.setDomain(record.domain());
        entity.setAction(record.action());
        entity.setOutcome(record.outcome());
        entity.setRawPayload(record.rawPayload());
        entity.setParsedAttributes(record.parsedAttributesJson() != null ? record.parsedAttributesJson() : "{}");
        return entity;
    }

    @PreDestroy
    public void shutdown() {
        executor.shutdownNow();
    }

    private static final class CountingInputStream extends FilterInputStream {
        private final AtomicLong counter;

        private CountingInputStream(InputStream in, AtomicLong counter) {
            super(in);
            this.counter = counter;
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b != -1) {
                counter.incrementAndGet();
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int count = super.read(b, off, len);
            if (count > 0) {
                counter.addAndGet(count);
            }
            return count;
        }
    }
}
