package com.tracenet.service.storage;

import com.tracenet.domain.evidence.UploadLease;
import com.tracenet.domain.evidence.UploadLeaseRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CasStorageServiceTest {

    @TempDir
    Path tempDir;

    @Mock
    private UploadLeaseRepository leaseRepository;

    private CasStorageService casStorageService;

    @BeforeEach
    void setUp() {
        casStorageService = new CasStorageService(tempDir.toString(), leaseRepository);
        lenient().when(leaseRepository.save(any(UploadLease.class))).thenAnswer(inv -> {
            UploadLease lease = inv.getArgument(0);
            lease.setId(UUID.randomUUID());
            return lease;
        });
    }

    @Test
    @DisplayName("Should store evidence atomically in sharded CAS layout with valid SHA-256")
    void shouldStoreEvidenceAtomicallyWithSha256() throws Exception {
        byte[] content = "Dec 30 14:22:01 bastion sshd[101]: Failed password for root from 203.0.113.5 port 22 ssh2"
                .getBytes(StandardCharsets.UTF_8);
        String expectedHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        UUID investigationId = UUID.randomUUID();

        StoredEvidence stored = casStorageService.store(new ByteArrayInputStream(content), investigationId);

        assertThat(stored.sha256Hash()).isEqualTo(expectedHash);
        assertThat(stored.duplicate()).isFalse();
        assertThat(stored.sizeBytes()).isEqualTo(content.length);
        assertThat(stored.relativeCasPath())
                .isEqualTo(expectedHash.substring(0, 2) + "/" + expectedHash.substring(2, 4) + "/" + expectedHash);
        assertThat(Files.exists(stored.finalPath())).isTrue();
        assertThat(Files.readAllBytes(stored.finalPath())).isEqualTo(content);
        assertThat(stored.finalPath().toFile().canWrite()).isFalse();
        if (Files.getFileAttributeView(stored.finalPath(), PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS) != null) {
            Set<PosixFilePermission> perms = Files.getPosixFilePermissions(stored.finalPath(), LinkOption.NOFOLLOW_LINKS);
            assertThat(perms).isEqualTo(EnumSet.of(PosixFilePermission.OWNER_READ));
        }
        try (Stream<Path> stagingEntries = Files.list(casStorageService.getStagingDir())) {
            assertThat(stagingEntries).isEmpty();
        }

        verify(leaseRepository).save(any(UploadLease.class));
        verify(leaseRepository).bindTargetSha256(any(), eq(expectedHash), any(), any());
        verify(leaseRepository).deleteById(any());
    }

    @Test
    @DisplayName("Should deduplicate identical content without overwriting existing read-only blob")
    void shouldDeduplicateIdenticalContent() throws Exception {
        byte[] content = "identical forensic payload".getBytes(StandardCharsets.UTF_8);
        UUID invId = UUID.randomUUID();

        StoredEvidence first = casStorageService.store(new ByteArrayInputStream(content), invId);
        StoredEvidence second = casStorageService.store(new ByteArrayInputStream(content), invId);

        assertThat(first.duplicate()).isFalse();
        assertThat(second.duplicate()).isTrue();
        assertThat(second.sha256Hash()).isEqualTo(first.sha256Hash());
        assertThat(second.finalPath()).isEqualTo(first.finalPath());
    }

    @Test
    @DisplayName("Should clean up staging file and lease when upload stream fails mid-write")
    void shouldCleanUpStagingFileAndLeaseOnStreamFailure() throws Exception {
        InputStream failingStream = new InputStream() {
            private int calls = 0;

            @Override
            public int read() throws IOException {
                if (calls++ == 0) {
                    return 'A';
                }
                throw new IOException("Simulated stream interruption");
            }
        };

        assertThatThrownBy(() -> casStorageService.store(failingStream, UUID.randomUUID()))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("Simulated stream interruption");

        try (Stream<Path> stagingEntries = Files.list(casStorageService.getStagingDir())) {
            assertThat(stagingEntries).isEmpty();
        }
        verify(leaseRepository).save(any(UploadLease.class));
        verify(leaseRepository).deleteById(any());
    }

    @Test
    @DisplayName("Should reject path traversal and invalid SHA-256 addresses")
    void shouldRejectPathTraversalAndInvalidHash() {
        assertThatThrownBy(() -> casStorageService.resolveCasPath("../../etc/passwd"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> casStorageService.resolveCasPath("not-a-valid-sha256"))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> casStorageService.resolveCasPath(null))
                .isInstanceOf(SecurityException.class);
    }
}
