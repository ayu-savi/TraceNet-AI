package com.tracenet.service.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.parser.*;
import com.tracenet.service.storage.CasStorageService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.*;

class EvidenceIngestionReliabilityTest {

    @TempDir
    Path tempDir;

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    @DisplayName("Streams 5,000 NDJSON records in batches of 500 with zero per-row fingerprint queries")
    void streamsLargeFileInConstantSizedBatches() throws Exception {
        ProcessingJobRepository jobRepo = mock(ProcessingJobRepository.class);
        EvidenceRepository evidenceRepo = mock(EvidenceRepository.class);
        ForensicEventRepository eventRepo = mock(ForensicEventRepository.class);
        UploadLeaseRepository leaseRepo = mock(UploadLeaseRepository.class);

        CasStorageService cas = new CasStorageService(tempDir.toString(), leaseRepo);
        ProcessingJobService jobService = new ProcessingJobService(jobRepo, new MockEnvironment());
        ParserRegistry registry = new ParserRegistry(List.of(new JsonNdjsonLogParser(objectMapper)));
        EvidenceIngestionWorker worker = new EvidenceIngestionWorker(jobService, evidenceRepo, eventRepo, cas, registry);

        try {
            int totalLines = 5_000;
            StringBuilder sb = new StringBuilder(totalLines * 120);
            for (int i = 0; i < totalLines; i++) {
                sb.append("{\"timestamp\":\"2026-12-31T10:00:00Z\",\"event_type\":\"NET_CONN\",\"source_ip\":\"10.0.0.")
                        .append((i % 200) + 1)
                        .append("\",\"destination_ip\":\"198.51.100.1\",\"severity\":\"MEDIUM\"}\n");
            }
            byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
            String sha = sha256Hex(bytes);
            Path blob = cas.resolveCasPath(sha);
            Files.createDirectories(blob.getParent());
            Files.write(blob, bytes);

            UUID invId = UUID.randomUUID();
            UUID evId = UUID.randomUUID();
            UUID jobId = UUID.randomUUID();
            Evidence evidence = new Evidence(invId, "large.jsonl", bytes.length, EvidenceFileType.JSON,
                    "application/x-ndjson", sha, cas.buildRelativeCasPath(sha), "sensor-1", null, UUID.randomUUID());
            evidence.setId(evId);

            ProcessingJob job = new ProcessingJob(evId, invId);
            job.setId(jobId);
            job.setStatus(JobStatus.RUNNING);
            job.setLockedBy("worker-large");

            AtomicInteger insertedEvents = new AtomicInteger(0);
            when(evidenceRepo.findById(evId)).thenReturn(Optional.of(evidence));
            when(jobRepo.findById(jobId)).thenReturn(Optional.of(job));
            when(eventRepo.findExistingFingerprints(anyCollection())).thenReturn(Collections.emptySet());
            when(eventRepo.saveAll(anyCollection())).thenAnswer(inv -> {
                Collection<ForensicEvent> batch = inv.getArgument(0);
                assertThat(batch.size()).isLessThanOrEqualTo(500);
                insertedEvents.addAndGet(batch.size());
                return List.copyOf(batch);
            });

            worker.processJob(job, "worker-large");

            assertThat(insertedEvents.get()).isEqualTo(totalLines);
            verify(eventRepo, times(totalLines / 500)).findExistingFingerprints(anyCollection());
            verify(eventRepo, never()).existsByEventFingerprint(anyString());
            assertThat(evidence.getStatus()).isEqualTo(EvidenceStatus.ANALYZED);
            assertThat(job.getStatus()).isEqualTo(JobStatus.COMPLETED);
            assertThat(job.getProgressPercent()).isEqualTo(100);
            assertThat(job.getRecordsProcessed()).isEqualTo(totalLines);
            assertThat(job.getRecordsFailed()).isZero();
        } finally {
            worker.shutdown();
        }
    }

    @Test
    @DisplayName("Aborts parsing when malformed line ratio exceeds 50% in first 1,000 non-blank lines")
    void abortsWhenMalformedThresholdExceeded() throws Exception {
        ProcessingJobRepository jobRepo = mock(ProcessingJobRepository.class);
        EvidenceRepository evidenceRepo = mock(EvidenceRepository.class);
        ForensicEventRepository eventRepo = mock(ForensicEventRepository.class);
        UploadLeaseRepository leaseRepo = mock(UploadLeaseRepository.class);

        CasStorageService cas = new CasStorageService(tempDir.toString(), leaseRepo);
        ProcessingJobService jobService = new ProcessingJobService(jobRepo, new MockEnvironment());
        ParserRegistry registry = new ParserRegistry(List.of(new JsonNdjsonLogParser(objectMapper)));
        EvidenceIngestionWorker worker = new EvidenceIngestionWorker(jobService, evidenceRepo, eventRepo, cas, registry);

        try {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 600; i++) {
                sb.append("NOT_JSON_GARBAGE_").append(i).append('\n');
            }
            for (int i = 0; i < 450; i++) {
                sb.append("{\"timestamp\":\"2026-12-31T10:00:00Z\",\"event_type\":\"OK\"}\n");
            }
            byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
            String sha = sha256Hex(bytes);
            Path blob = cas.resolveCasPath(sha);
            Files.createDirectories(blob.getParent());
            Files.write(blob, bytes);

            UUID invId = UUID.randomUUID();
            UUID evId = UUID.randomUUID();
            UUID jobId = UUID.randomUUID();
            Evidence evidence = new Evidence(invId, "corrupt.jsonl", bytes.length, EvidenceFileType.JSON,
                    "application/x-ndjson", sha, cas.buildRelativeCasPath(sha), "sensor-bad", null, UUID.randomUUID());
            evidence.setId(evId);

            ProcessingJob job = new ProcessingJob(evId, invId);
            job.setId(jobId);
            job.setStatus(JobStatus.RUNNING);
            job.setLockedBy("worker-retry");
            job.setMaxRetries(3);

            when(evidenceRepo.findById(evId)).thenReturn(Optional.of(evidence));
            when(jobRepo.findById(jobId)).thenReturn(Optional.of(job));
            when(jobRepo.save(any(ProcessingJob.class))).thenAnswer(inv -> inv.getArgument(0));

            // Attempt 1: re-queued for retry, evidence returns to UPLOADED
            worker.processJob(job, "worker-retry");
            assertThat(job.getStatus()).isEqualTo(JobStatus.PENDING);
            assertThat(job.getRetryCount()).isEqualTo(1);
            assertThat(evidence.getStatus()).isEqualTo(EvidenceStatus.UPLOADED);
            assertThat(evidence.getErrorMessage()).contains("Attempt 1/3 failed");

            // Simulate exhausting retries
            job.setRetryCount(2);
            job.setStatus(JobStatus.RUNNING);
            job.setLockedBy("worker-retry");
            worker.processJob(job, "worker-retry");
            assertThat(job.getStatus()).isEqualTo(JobStatus.FAILED);
            assertThat(job.getRetryCount()).isEqualTo(3);
            assertThat(evidence.getStatus()).isEqualTo(EvidenceStatus.FAILED);
            assertThat(evidence.getErrorMessage()).contains("Malformed record threshold exceeded");
        } finally {
            worker.shutdown();
        }
    }

    @Test
    @DisplayName("EvidenceFileTypeDetector sniffs log formats and rejects disguised binary payloads")
    void detectsFormatsAndRejectsBinaries() throws Exception {
        EvidenceFileTypeDetector detector = new EvidenceFileTypeDetector();

        Path jsonAsTxt = tempDir.resolve("misnamed.txt");
        Files.writeString(jsonAsTxt, "{\"timestamp\":\"2026-12-31T10:00:00Z\",\"event_type\":\"AUTH\"}\n");
        assertThat(detector.detect(jsonAsTxt, "misnamed.txt", "text/plain")).isEqualTo(EvidenceFileType.JSON);

        Path syslog = tempDir.resolve("stream.log");
        Files.writeString(syslog, "<134>1 2026-12-31T10:00:00Z host app 123 ID47 - hello\n");
        assertThat(detector.detect(syslog, "stream.log", "text/plain")).isEqualTo(EvidenceFileType.SYSLOG);

        Path csv = tempDir.resolve("export.data");
        Files.writeString(csv, "timestamp,source_ip,destination_ip,event_type\n2026-12-31T10:00:00Z,1.1.1.1,2.2.2.2,TCP\n");
        assertThat(detector.detect(csv, "export.data", "text/plain")).isEqualTo(EvidenceFileType.CSV);

        Path peBinary = tempDir.resolve("fake_pe.log");
        Files.write(peBinary, new byte[]{'M', 'Z', (byte) 0x90, 0x00, 0x03});
        assertThatThrownBy(() -> detector.detect(peBinary, "fake_pe.log", "text/plain"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("PE/MZ");

        Path elfBinary = tempDir.resolve("fake_elf.log");
        Files.write(elfBinary, new byte[]{0x7F, 'E', 'L', 'F', 0x02});
        assertThatThrownBy(() -> detector.validateTextEvidence(elfBinary))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ELF");

        Path pdfBinary = tempDir.resolve("fake.csv");
        Files.write(pdfBinary, "%PDF-1.7\n".getBytes(StandardCharsets.UTF_8));
        assertThatThrownBy(() -> detector.validateTextEvidence(pdfBinary))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("PDF");
    }

    @Test
    @DisplayName("Concurrent workers claim distinct jobs without double-processing")
    void concurrentWorkersClaimDistinctJobs() throws Exception {
        ProcessingJobRepository jobRepo = mock(ProcessingJobRepository.class);
        List<ProcessingJob> store = Collections.synchronizedList(new ArrayList<>());
        for (int i = 0; i < 8; i++) {
            ProcessingJob job = new ProcessingJob(UUID.randomUUID(), UUID.randomUUID());
            job.setId(UUID.randomUUID());
            store.add(job);
        }

        when(jobRepo.findByStatus(JobStatus.PENDING)).thenAnswer(inv -> {
            synchronized (store) {
                return store.stream().filter(j -> j.getStatus() == JobStatus.PENDING).toList();
            }
        });
        when(jobRepo.save(any(ProcessingJob.class))).thenAnswer(inv -> inv.getArgument(0));

        ProcessingJobService service = new ProcessingJobService(jobRepo, new MockEnvironment());
        ExecutorService pool = Executors.newFixedThreadPool(4);
        Set<UUID> claimedIds = ConcurrentHashMap.newKeySet();
        CountDownLatch latch = new CountDownLatch(12);

        try {
            for (int i = 0; i < 12; i++) {
                String workerName = "worker-" + i;
                pool.submit(() -> {
                    try {
                        service.claimNextJob(workerName, Duration.ofMinutes(5))
                                .ifPresent(j -> {
                                    boolean added = claimedIds.add(j.getId());
                                    assertThat(added).as("Job must not be claimed twice").isTrue();
                                });
                    } finally {
                        latch.countDown();
                    }
                });
            }
            assertThat(latch.await(10, TimeUnit.SECONDS)).isTrue();
            assertThat(claimedIds).hasSize(8);
        } finally {
            pool.shutdownNow();
        }
    }

    private String sha256Hex(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }
}
