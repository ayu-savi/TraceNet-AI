package com.tracenet.service.evidence;

import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.parser.EvidenceParser;
import com.tracenet.service.parser.ParseContext;
import com.tracenet.service.parser.ParsedEventRecord;
import com.tracenet.service.parser.ParserRegistry;
import com.tracenet.service.storage.CasStorageService;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@Service
public class EvidenceIngestionWorker {

    private static final Logger log = LoggerFactory.getLogger(EvidenceIngestionWorker.class);
    private static final int BATCH_SIZE = 500;
    private static final Duration JOB_LEASE_TIMEOUT = Duration.ofMinutes(5);

    private final ProcessingJobService processingJobService;
    private final EvidenceRepository evidenceRepository;
    private final ForensicEventRepository eventRepository;
    private final CasStorageService casStorageService;
    private final ParserRegistry parserRegistry;
    private final String workerId;
    private final ExecutorService executor;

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

        int recordsProcessed = 0;
        int recordsFailed = 0;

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

            EvidenceParser parser = parserRegistry.getParser(evidence.getFileType());
            ParseContext context = new ParseContext(
                    evidence.getInvestigationId(),
                    evidence.getId(),
                    evidence.getSha256Hash()
            );

            processingJobService.heartbeat(job.getId(), ownerWorkerId, JobStage.PARSING, 10, 0, 0);

            int totalNonBlankLines = countNonBlankLines(casPath);
            List<ParsedEventRecord> parsedRecords;
            try (InputStream is = Files.newInputStream(casPath, LinkOption.NOFOLLOW_LINKS)) {
                parsedRecords = parser.parseStream(context, is);
            }

            int expectedDataLines = evidence.getFileType() == EvidenceFileType.CSV && totalNonBlankLines > 0
                    ? Math.max(totalNonBlankLines - 1, parsedRecords.size())
                    : totalNonBlankLines;
            recordsFailed = Math.max(0, expectedDataLines - parsedRecords.size());

            processingJobService.heartbeat(job.getId(), ownerWorkerId, JobStage.EXTRACTING, 50, 0, recordsFailed);

            List<ForensicEvent> batch = new ArrayList<>(BATCH_SIZE);
            for (int i = 0; i < parsedRecords.size(); i++) {
                ParsedEventRecord record = parsedRecords.get(i);
                if (eventRepository.existsByEventFingerprint(record.eventFingerprint())) {
                    recordsProcessed++;
                    continue;
                }
                batch.add(toEntity(evidence, record));
                recordsProcessed++;

                if (batch.size() >= BATCH_SIZE) {
                    eventRepository.saveAll(new ArrayList<>(batch));
                    batch.clear();
                    int progress = parsedRecords.isEmpty() ? 90 : 50 + (int) (((i + 1.0) / parsedRecords.size()) * 45);
                    processingJobService.heartbeat(
                            job.getId(), ownerWorkerId, JobStage.EXTRACTING, progress, recordsProcessed, recordsFailed
                    );
                }
            }

            if (!batch.isEmpty()) {
                eventRepository.saveAll(batch);
            }

            evidence.setStatus(EvidenceStatus.ANALYZED);
            evidence.setErrorMessage(null);
            evidenceRepository.save(evidence);

            processingJobService.completeJob(job.getId(), ownerWorkerId, recordsProcessed, recordsFailed);
            log.info("Processed evidence {} ({} records processed, {} skipped/malformed)",
                    evidence.getId(), recordsProcessed, recordsFailed);
        } catch (Exception ex) {
            log.error("Evidence ingestion failed for job {} / evidence {}", job.getId(), evidence.getId(), ex);
            evidence.setStatus(EvidenceStatus.FAILED);
            evidence.setErrorMessage(ex.getMessage());
            evidenceRepository.save(evidence);
            processingJobService.failJob(job.getId(), ex.getMessage());
        }
    }

    private int countNonBlankLines(Path path) throws IOException {
        int count = 0;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isBlank()) {
                    count++;
                }
            }
        }
        return count;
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
}
