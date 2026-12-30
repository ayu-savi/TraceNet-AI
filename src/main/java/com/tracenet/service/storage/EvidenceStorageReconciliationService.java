package com.tracenet.service.storage;

import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.evidence.UploadLeaseRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.file.*;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

@Service
public class EvidenceStorageReconciliationService {

    private static final Logger log = LoggerFactory.getLogger(EvidenceStorageReconciliationService.class);
    private static final Duration STAGING_MAX_AGE = Duration.ofHours(24);
    private static final Duration DEFAULT_ORPHAN_GRACE = Duration.ofMinutes(60);

    private final CasStorageService casStorageService;
    private final UploadLeaseRepository uploadLeaseRepository;
    private final EvidenceRepository evidenceRepository;

    public EvidenceStorageReconciliationService(
            CasStorageService casStorageService,
            UploadLeaseRepository uploadLeaseRepository,
            EvidenceRepository evidenceRepository
    ) {
        this.casStorageService = casStorageService;
        this.uploadLeaseRepository = uploadLeaseRepository;
        this.evidenceRepository = evidenceRepository;
    }

    @Scheduled(cron = "0 0 * * * *")
    public int reapExpiredStagingFiles() {
        return purgeOrphanStagingFiles(false, STAGING_MAX_AGE);
    }

    @Transactional
    public ReconciliationReport reconcile(boolean dryRun, Duration gracePeriod) {
        Duration effectiveGrace = gracePeriod != null ? gracePeriod : DEFAULT_ORPHAN_GRACE;
        int stagingPurged = purgeOrphanStagingFiles(dryRun, STAGING_MAX_AGE);
        int missingFlagged = detectMissingPayloads(dryRun);
        int quarantined = quarantineOrphanCasBlobs(dryRun, effectiveGrace);

        return new ReconciliationReport(dryRun, stagingPurged, quarantined, missingFlagged);
    }

    public int purgeOrphanStagingFiles(boolean dryRun, Duration maxAge) {
        Path stagingDir = casStorageService.getStagingDir();
        if (!Files.exists(stagingDir)) {
            return 0;
        }
        Instant now = Instant.now();
        Instant cutoff = now.minus(maxAge);
        int purged = 0;

        try (Stream<Path> stream = Files.list(stagingDir)) {
            List<Path> candidates = stream
                    .filter(Files::isRegularFile)
                    .filter(path -> isOlderThan(path, cutoff))
                    .toList();

            for (Path candidate : candidates) {
                if (uploadLeaseRepository.hasActiveLeaseForStagingPath(candidate.toString(), now)) {
                    continue;
                }
                if (!dryRun) {
                    try {
                        Files.deleteIfExists(candidate);
                    } catch (IOException ex) {
                        log.warn("Failed to purge orphaned staging file {}: {}", candidate, ex.getMessage());
                        continue;
                    }
                }
                purged++;
            }
        } catch (IOException ex) {
            log.error("Failed to scan staging directory {}", stagingDir, ex);
        }

        return purged;
    }

    private int detectMissingPayloads(boolean dryRun) {
        List<Evidence> active = evidenceRepository.findByStatusNot(EvidenceStatus.CORRUPTED_MISSING_PAYLOAD);
        int missing = 0;

        for (Evidence evidence : active) {
            Path expectedPath;
            try {
                expectedPath = casStorageService.resolveCasPath(evidence.getSha256Hash());
            } catch (SecurityException ex) {
                log.error("Invalid stored hash for evidence {}: {}", evidence.getId(), ex.getMessage());
                missing++;
                continue;
            }
            if (!Files.exists(expectedPath, LinkOption.NOFOLLOW_LINKS)) {
                missing++;
                if (!dryRun) {
                    evidence.setStatus(EvidenceStatus.CORRUPTED_MISSING_PAYLOAD);
                    evidence.setErrorMessage("CRITICAL: Physical CAS blob missing at " + expectedPath);
                    evidenceRepository.save(evidence);
                }
            }
        }

        return missing;
    }

    private int quarantineOrphanCasBlobs(boolean dryRun, Duration gracePeriod) {
        Path casRoot = casStorageService.getCasRoot();
        Path quarantineDir = casStorageService.getQuarantineDir();
        Instant now = Instant.now();
        Instant cutoff = now.minus(gracePeriod);
        int quarantined = 0;

        try (Stream<Path> stream = Files.walk(casRoot, 3)) {
            List<Path> blobs = stream
                    .filter(p -> !p.startsWith(casStorageService.getStagingDir()))
                    .filter(p -> !p.startsWith(quarantineDir))
                    .filter(Files::isRegularFile)
                    .filter(p -> isOlderThan(p, cutoff))
                    .toList();

            for (Path blob : blobs) {
                String name = blob.getFileName().toString();
                if (!name.matches("^[a-f0-9]{64}$")) {
                    continue;
                }
                boolean referencedByEvidence = evidenceRepository.findAll().stream()
                        .anyMatch(ev -> name.equalsIgnoreCase(ev.getSha256Hash()));
                boolean protectedByLease = uploadLeaseRepository.findByLeaseExpiresAtBefore(Instant.MAX).stream()
                        .anyMatch(lease -> name.equalsIgnoreCase(lease.getTargetSha256())
                                && lease.getLeaseExpiresAt().isAfter(now));

                if (!referencedByEvidence && !protectedByLease) {
                    if (!dryRun) {
                        Path target = quarantineDir.resolve(name + ".quarantined");
                        try {
                            Files.createDirectories(quarantineDir);
                            Files.move(blob, target, StandardCopyOption.REPLACE_EXISTING);
                        } catch (IOException ex) {
                            log.warn("Failed to quarantine orphan CAS blob {}: {}", blob, ex.getMessage());
                            continue;
                        }
                    }
                    quarantined++;
                }
            }
        } catch (IOException ex) {
            log.error("Failed to scan CAS root {} for orphan blobs", casRoot, ex);
        }

        return quarantined;
    }

    private boolean isOlderThan(Path path, Instant cutoff) {
        try {
            return Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS).toInstant().isBefore(cutoff);
        } catch (IOException ex) {
            return false;
        }
    }
}
