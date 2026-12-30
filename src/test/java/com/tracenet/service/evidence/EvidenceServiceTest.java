package com.tracenet.service.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.DuplicateResourceException;
import com.tracenet.api.evidence.dto.EvidenceResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.*;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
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
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class EvidenceServiceTest {

    @TempDir
    Path tempDir;

    @Mock
    private InvestigationRepository investigationRepository;

    @Mock
    private EvidenceRepository evidenceRepository;

    @Mock
    private ProcessingJobRepository jobRepository;

    @Mock
    private ForensicEventRepository eventRepository;

    @Mock
    private UploadLeaseRepository uploadLeaseRepository;

    @Mock
    private AuditLogRepository auditLogRepository;

    @Mock
    private PlatformTransactionManager transactionManager;

    private EvidenceIngestionWorker ingestionWorker;
    private EvidenceService evidenceService;
    private UserPrincipal principal;
    private UUID investigationId;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper();
        CasStorageService casStorageService = new CasStorageService(tempDir.toString(), uploadLeaseRepository);
        ProcessingJobService processingJobService = new ProcessingJobService(jobRepository, new MockEnvironment());
        ParserRegistry parserRegistry = new ParserRegistry(List.of(new LinuxAuthLogParser(objectMapper)));
        ingestionWorker = new EvidenceIngestionWorker(
                processingJobService,
                evidenceRepository,
                eventRepository,
                casStorageService,
                parserRegistry
        );
        TransactionTemplate transactionTemplate = new TransactionTemplate(transactionManager);
        lenient().when(transactionManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());
        evidenceService = new EvidenceService(
                investigationRepository,
                evidenceRepository,
                jobRepository,
                eventRepository,
                casStorageService,
                processingJobService,
                ingestionWorker,
                auditLogRepository,
                objectMapper,
                transactionTemplate
        );

        User user = new User("analyst", "analyst@tracenet.ai", "hash", "Forensic Analyst", Role.ROLE_INVESTIGATOR);
        user.setId(UUID.randomUUID());
        principal = UserPrincipal.create(user);
        investigationId = UUID.randomUUID();

        lenient().when(uploadLeaseRepository.save(any(UploadLease.class))).thenAnswer(inv -> {
            UploadLease lease = inv.getArgument(0);
            lease.setId(UUID.randomUUID());
            return lease;
        });
    }

    @AfterEach
    void tearDown() {
        ingestionWorker.shutdown();
    }

    @Test
    @DisplayName("Should upload evidence to CAS, enqueue job, and write audit log")
    void shouldUploadEvidenceAndEnqueueJob() throws Exception {
        byte[] content = "Dec 30 10:00:00 host sshd[1]: Accepted publickey for alice from 10.0.0.1 port 22 ssh2"
                .getBytes(StandardCharsets.UTF_8);
        String expectedHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        MockMultipartFile file = new MockMultipartFile("file", "auth.log", "text/plain", content);

        when(investigationRepository.existsById(investigationId)).thenReturn(true);
        when(evidenceRepository.existsByInvestigationIdAndSha256Hash(investigationId, expectedHash)).thenReturn(false);
        when(evidenceRepository.save(any(Evidence.class))).thenAnswer(inv -> {
            Evidence ev = inv.getArgument(0);
            if (ev.getId() == null) {
                ev.setId(UUID.randomUUID());
            }
            return ev;
        });
        when(jobRepository.save(any(ProcessingJob.class))).thenAnswer(inv -> {
            ProcessingJob job = inv.getArgument(0);
            if (job.getId() == null) {
                job.setId(UUID.randomUUID());
            }
            return job;
        });
        lenient().when(jobRepository.findByStatus(JobStatus.PENDING)).thenReturn(List.of());

        EvidenceResponse response = evidenceService.uploadEvidence(
                investigationId, file, null, "Bastion-01", "SSH auth log", principal, "127.0.0.1", "JUnit"
        );

        assertThat(response.fileName()).isEqualTo("auth.log");
        assertThat(response.fileType()).isEqualTo(EvidenceFileType.AUTH_LOG);
        assertThat(response.sha256Hash()).isEqualTo(expectedHash);
        assertThat(response.status()).isEqualTo(EvidenceStatus.UPLOADED);
        assertThat(response.latestJob()).isNotNull();
        assertThat(response.latestJob().status()).isEqualTo(JobStatus.PENDING);

        ArgumentCaptor<AuditLog> auditCaptor = ArgumentCaptor.forClass(AuditLog.class);
        verify(auditLogRepository).save(auditCaptor.capture());
        assertThat(auditCaptor.getValue().getAction()).isEqualTo("EVIDENCE_UPLOADED");
        assertThat(auditCaptor.getValue().getDetails()).contains(expectedHash);
    }

    @Test
    @DisplayName("Should reject duplicate SHA-256 evidence within the same investigation")
    void shouldRejectDuplicateEvidence() throws Exception {
        byte[] content = "timestamp,event_type\n2026-12-30T10:00:00Z,AUTH_FAILED\n"
                .getBytes(StandardCharsets.UTF_8);
        String expectedHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        MockMultipartFile file = new MockMultipartFile("file", "dup.csv", "text/csv", content);

        when(investigationRepository.existsById(investigationId)).thenReturn(true);
        when(evidenceRepository.existsByInvestigationIdAndSha256Hash(investigationId, expectedHash)).thenReturn(true);

        assertThatThrownBy(() -> evidenceService.uploadEvidence(
                investigationId, file, EvidenceFileType.CSV, null, null, principal, "127.0.0.1", "JUnit"
        )).isInstanceOf(DuplicateResourceException.class);

        verify(evidenceRepository, never()).save(any());
        verify(jobRepository, never()).save(any());
    }
}
