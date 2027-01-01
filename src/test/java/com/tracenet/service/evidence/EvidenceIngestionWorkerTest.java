package com.tracenet.service.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.parser.LinuxAuthLogParser;
import com.tracenet.service.parser.ParserRegistry;
import com.tracenet.service.storage.CasStorageService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.env.MockEnvironment;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class EvidenceIngestionWorkerTest {

    @TempDir
    Path tempDir;

    @Mock
    private ProcessingJobRepository jobRepository;

    @Mock
    private EvidenceRepository evidenceRepository;

    @Mock
    private ForensicEventRepository eventRepository;

    @Mock
    private UploadLeaseRepository uploadLeaseRepository;

    private CasStorageService casStorageService;
    private EvidenceIngestionWorker worker;

    @BeforeEach
    void setUp() {
        casStorageService = new CasStorageService(tempDir.toString(), uploadLeaseRepository);
        ProcessingJobService processingJobService = new ProcessingJobService(jobRepository, new MockEnvironment());
        ParserRegistry parserRegistry = new ParserRegistry(List.of(new LinuxAuthLogParser(new ObjectMapper())));
        worker = new EvidenceIngestionWorker(
                processingJobService,
                evidenceRepository,
                eventRepository,
                casStorageService,
                parserRegistry
        );
    }

    @AfterEach
    void tearDown() {
        worker.shutdown();
    }

    @Test
    @DisplayName("Should parse valid auth lines, count malformed lines, and mark evidence ANALYZED")
    @SuppressWarnings("unchecked")
    void shouldParseEvidenceAndCountMalformedLines() throws Exception {
        UUID invId = UUID.randomUUID();
        UUID evidenceId = UUID.randomUUID();
        UUID jobId = UUID.randomUUID();

        String logContent = """
                Dec 30 14:22:01 bastion sshd[101]: Failed password for root from 203.0.113.5 port 22 ssh2
                CORRUPTED_UNPARSEABLE_LINE
                Dec 30 14:22:05 bastion sshd[102]: Accepted publickey for alice from 10.0.0.2 port 50000 ssh2
                """;
        byte[] bytes = logContent.getBytes(StandardCharsets.UTF_8);
        String sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        Path blobPath = casStorageService.resolveCasPath(sha256);
        Files.createDirectories(blobPath.getParent());
        Files.write(blobPath, bytes);

        Evidence evidence = new Evidence(
                invId, "auth.log", bytes.length, EvidenceFileType.AUTH_LOG, "text/plain",
                sha256, casStorageService.buildRelativeCasPath(sha256), "bastion", null, UUID.randomUUID()
        );
        evidence.setId(evidenceId);

        ProcessingJob job = new ProcessingJob(evidenceId, invId);
        job.setId(jobId);
        job.setStatus(JobStatus.RUNNING);
        job.setLockedBy("worker-test");

        when(evidenceRepository.findById(evidenceId)).thenReturn(Optional.of(evidence));
        when(jobRepository.findById(jobId)).thenReturn(Optional.of(job));
        when(eventRepository.findExistingFingerprints(anyCollection())).thenReturn(Collections.emptySet());

        worker.processJob(job, "worker-test");

        ArgumentCaptor<List<ForensicEvent>> batchCaptor = ArgumentCaptor.forClass(List.class);
        verify(eventRepository).saveAll(batchCaptor.capture());
        verify(eventRepository, never()).existsByEventFingerprint(anyString());
        assertThat(batchCaptor.getValue()).hasSize(2);
        assertThat(evidence.getStatus()).isEqualTo(EvidenceStatus.ANALYZED);

        assertThat(job.getStatus()).isEqualTo(JobStatus.COMPLETED);
        assertThat(job.getStage()).isEqualTo(JobStage.COMPLETED);
        assertThat(job.getProgressPercent()).isEqualTo(100);
        assertThat(job.getRecordsProcessed()).isEqualTo(2);
        assertThat(job.getRecordsFailed()).isEqualTo(1);
    }
}
