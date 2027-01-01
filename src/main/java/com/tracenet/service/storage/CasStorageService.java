package com.tracenet.service.storage;

import com.tracenet.domain.evidence.UploadLease;
import com.tracenet.domain.evidence.UploadLeaseRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.*;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

@Service
public class CasStorageService {

    private static final Logger log = LoggerFactory.getLogger(CasStorageService.class);
    private static final int BUFFER_SIZE = 64 * 1024;
    private static final long LEASE_PULSE_BYTES = 50L * 1024 * 1024;
    private static final Duration LEASE_PULSE_INTERVAL = Duration.ofSeconds(60);
    private static final Duration LEASE_TTL = Duration.ofMinutes(30);

    private final Path casRoot;
    private final Path stagingDir;
    private final Path quarantineDir;
    private final UploadLeaseRepository uploadLeaseRepository;

    public CasStorageService(
            @Value("${tracenet.storage.cas-root:./data/evidence_storage}") String casRootPath,
            UploadLeaseRepository uploadLeaseRepository
    ) {
        this.casRoot = validateAndPrepareRoot(casRootPath);
        this.stagingDir = this.casRoot.resolve(".tmp");
        this.quarantineDir = this.casRoot.resolve(".quarantine");
        this.uploadLeaseRepository = uploadLeaseRepository;
        ensureDirectories();
    }

    public StoredEvidence store(InputStream inputStream, UUID investigationId) throws IOException {
        if (inputStream == null) {
            throw new IllegalArgumentException("Upload stream must not be null");
        }
        if (investigationId == null) {
            throw new IllegalArgumentException("Investigation ID must not be null");
        }

        ensureDirectories();
        Path tempFile = resolveSafeChild(stagingDir, "upload_" + UUID.randomUUID() + ".tmp");
        Instant now = Instant.now();
        UploadLease lease = uploadLeaseRepository.save(
                new UploadLease(investigationId, tempFile.toString(), now.plus(LEASE_TTL))
        );

        boolean retainLeaseForCaller = false;
        try {
            String sha256 = streamToTempFileAndHash(inputStream, tempFile, lease.getId());
            rejectSymbolicLink(tempFile);

            String relativeCasPath = buildRelativeCasPath(sha256);
            Path finalPath = resolveCasPath(sha256);
            Files.createDirectories(finalPath.getParent());
            rejectSymbolicLink(finalPath.getParent());

            uploadLeaseRepository.bindTargetSha256(
                    lease.getId(),
                    sha256,
                    Instant.now().plus(LEASE_TTL),
                    Instant.now()
            );

            if (Files.exists(finalPath, LinkOption.NOFOLLOW_LINKS)) {
                rejectSymbolicLink(finalPath);
                verifyExistingBlobIntegrity(finalPath, sha256);
                Files.deleteIfExists(tempFile);
                uploadLeaseRepository.deleteById(lease.getId());
                return new StoredEvidence(finalPath, relativeCasPath, sha256, Files.size(finalPath), true);
            }

            moveAtomically(tempFile, finalPath);
            markReadOnly(finalPath);
            long sizeBytes = Files.size(finalPath);

            // Release immediately if caller doesn't pass leaseId to a wrapping transaction
            uploadLeaseRepository.deleteById(lease.getId());
            retainLeaseForCaller = true;

            return new StoredEvidence(finalPath, relativeCasPath, sha256, sizeBytes, false);
        } finally {
            if (!retainLeaseForCaller) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException cleanupEx) {
                    log.warn("Failed to remove staging file {}: {}", tempFile, cleanupEx.getMessage());
                }
                try {
                    uploadLeaseRepository.deleteById(lease.getId());
                } catch (Exception leaseEx) {
                    log.warn("Failed to clean up upload lease {}: {}", lease.getId(), leaseEx.getMessage());
                }
            }
        }
    }

    @Transactional
    public void releaseLease(UUID leaseId) {
        if (leaseId != null) {
            uploadLeaseRepository.deleteById(leaseId);
        }
    }

    public Path resolveCasPath(String sha256Hash) {
        String normalized = validateSha256(sha256Hash);
        String relative = buildRelativeCasPath(normalized);
        return resolveSafeChild(casRoot, relative);
    }

    public String buildRelativeCasPath(String sha256Hash) {
        String normalized = validateSha256(sha256Hash);
        return normalized.substring(0, 2) + "/" + normalized.substring(2, 4) + "/" + normalized;
    }

    public String validateSha256(String sha256Hash) {
        if (sha256Hash == null || !sha256Hash.matches("(?i)^[a-f0-9]{64}$")) {
            throw new SecurityException("Invalid SHA-256 content address: path rejected");
        }
        return sha256Hash.toLowerCase();
    }

    public Path getCasRoot() {
        return casRoot;
    }

    public Path getStagingDir() {
        return stagingDir;
    }

    public Path getQuarantineDir() {
        return quarantineDir;
    }

    public void markReadOnly(Path path) throws IOException {
        PosixFileAttributeView posixView = Files.getFileAttributeView(
                path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posixView != null) {
            try {
                Set<PosixFilePermission> perms = EnumSet.of(PosixFilePermission.OWNER_READ);
                posixView.setPermissions(perms);
                return;
            } catch (UnsupportedOperationException ex) {
                log.debug("POSIX permissions unsupported on {}, falling back", path);
            }
        }
        DosFileAttributeView dosView = Files.getFileAttributeView(
                path, DosFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (dosView != null) {
            dosView.setReadOnly(true);
            return;
        }
        if (!path.toFile().setReadOnly()) {
            log.warn("Could not enforce read-only attribute on CAS blob {}", path);
        }
    }

    public void verifyExistingBlobIntegrity(Path existingPath, String expectedSha256) throws IOException {
        String normalizedExpected = validateSha256(expectedSha256);
        String actual = computeSha256(existingPath);
        if (!actual.equalsIgnoreCase(normalizedExpected)) {
            throw new SecurityException("CAS integrity violation: expected " + normalizedExpected + " but found " + actual);
        }
    }

    public String computeSha256(Path path) throws IOException {
        rejectSymbolicLink(path);
        MessageDigest digest = newSha256Digest();
        try (InputStream is = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS);
             DigestInputStream dis = new DigestInputStream(is, digest)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            while (dis.read(buffer) != -1) {
                // Consume stream to update digest
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    public void rejectSymbolicLink(Path path) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Symbolic links are strictly prohibited in CAS vault: " + path);
        }
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            Path realPath = path.toRealPath(LinkOption.NOFOLLOW_LINKS);
            if (!realPath.startsWith(casRoot)) {
                throw new SecurityException("Path escapes CAS vault root: " + path);
            }
        }
    }

    private String streamToTempFileAndHash(InputStream inputStream, Path tempFile, UUID leaseId) throws IOException {
        MessageDigest digest = newSha256Digest();
        try (DigestInputStream dis = new DigestInputStream(inputStream, digest);
             OutputStream os = Files.newOutputStream(tempFile, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int bytesRead;
            long totalBytes = 0;
            long bytesAtLastPulse = 0;
            Instant lastPulseTime = Instant.now();

            while ((bytesRead = dis.read(buffer)) != -1) {
                os.write(buffer, 0, bytesRead);
                totalBytes += bytesRead;

                Instant now = Instant.now();
                boolean byteThreshold = (totalBytes - bytesAtLastPulse) >= LEASE_PULSE_BYTES;
                boolean timeThreshold = Duration.between(lastPulseTime, now).compareTo(LEASE_PULSE_INTERVAL) >= 0;
                if (byteThreshold || timeThreshold) {
                    uploadLeaseRepository.extendLease(leaseId, now.plus(LEASE_TTL), now);
                    bytesAtLastPulse = totalBytes;
                    lastPulseTime = now;
                }
            }
            os.flush();
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ex) {
            log.warn("ATOMIC_MOVE not supported across devices; falling back to safe move for {}", target);
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private Path resolveSafeChild(Path baseDir, String relativePath) {
        if (relativePath == null || relativePath.isBlank() || relativePath.contains("..")) {
            throw new SecurityException("Invalid relative path rejected: " + relativePath);
        }
        Path candidate = baseDir.resolve(relativePath).normalize().toAbsolutePath();
        if (!candidate.startsWith(baseDir.normalize().toAbsolutePath())) {
            throw new SecurityException("Path traversal attempt rejected: " + relativePath);
        }
        return candidate;
    }

    private Path validateAndPrepareRoot(String casRootPath) {
        try {
            Path root = Paths.get(casRootPath).normalize().toAbsolutePath();
            Files.createDirectories(root);
            return root.toRealPath(LinkOption.NOFOLLOW_LINKS);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to initialize CAS vault root: " + casRootPath, ex);
        }
    }

    private void ensureDirectories() {
        try {
            Files.createDirectories(casRoot);
            Files.createDirectories(stagingDir);
            Files.createDirectories(quarantineDir);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to create CAS vault directories under " + casRoot, ex);
        }
    }

    private MessageDigest newSha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", ex);
        }
    }
}
