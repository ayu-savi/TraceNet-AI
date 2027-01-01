package com.tracenet.service.job;

import com.tracenet.domain.evidence.JobStage;
import com.tracenet.domain.evidence.JobStatus;
import com.tracenet.domain.evidence.ProcessingJob;
import com.tracenet.domain.evidence.ProcessingJobRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class ProcessingJobService {

    private static final Logger log = LoggerFactory.getLogger(ProcessingJobService.class);
    private static final Duration BASE_RETRY_BACKOFF = Duration.ofSeconds(30);
    private final Object h2ClaimLock = new Object();

    private final ProcessingJobRepository jobRepository;
    private final Environment environment;

    @PersistenceContext
    private EntityManager entityManager;

    public ProcessingJobService(
            ProcessingJobRepository jobRepository,
            Environment environment
    ) {
        this.jobRepository = jobRepository;
        this.environment = environment;
    }

    @Transactional
    public ProcessingJob enqueue(UUID evidenceId, UUID investigationId) {
        ProcessingJob job = new ProcessingJob(evidenceId, investigationId);
        return jobRepository.save(job);
    }

    @Transactional
    @SuppressWarnings("unchecked")
    public Optional<ProcessingJob> claimNextJob(String workerId, Duration leaseTimeout) {
        if (isPostgreSql()) {
            String sql = """
                UPDATE processing_jobs
                SET status = 'RUNNING',
                    stage = CASE WHEN stage = 'PENDING' THEN 'PARSING' ELSE stage END,
                    locked_by = :workerId,
                    locked_at = CURRENT_TIMESTAMP,
                    last_heartbeat_at = CURRENT_TIMESTAMP,
                    started_at = COALESCE(started_at, CURRENT_TIMESTAMP),
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = (
                    SELECT id FROM processing_jobs
                    WHERE (status = 'PENDING' AND (retry_after IS NULL OR retry_after <= CURRENT_TIMESTAMP))
                       OR (status = 'RUNNING'
                           AND last_heartbeat_at < :staleCutoff
                           AND retry_count < max_retries)
                    ORDER BY created_at ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                RETURNING *
                """;
            Instant staleCutoff = Instant.now().minus(leaseTimeout);
            List<ProcessingJob> claimed = entityManager.createNativeQuery(sql, ProcessingJob.class)
                    .setParameter("workerId", workerId)
                    .setParameter("staleCutoff", staleCutoff)
                    .getResultList();
            return claimed.stream().findFirst();
        }

        // Portable H2 fallback for local/test profiles (synchronized to prevent double-claiming in-process)
        synchronized (h2ClaimLock) {
            Instant now = Instant.now();
            return jobRepository.findByStatus(JobStatus.PENDING).stream()
                    .filter(j -> j.getRetryAfter() == null || !j.getRetryAfter().isAfter(now))
                    .findFirst()
                    .map(job -> {
                        job.setStatus(JobStatus.RUNNING);
                        if (job.getStage() == JobStage.PENDING) {
                            job.setStage(JobStage.PARSING);
                        }
                        job.setLockedBy(workerId);
                        job.setLockedAt(now);
                        job.setLastHeartbeatAt(now);
                        if (job.getStartedAt() == null) {
                            job.setStartedAt(now);
                        }
                        return jobRepository.save(job);
                    });
        }
    }

    @Transactional
    public boolean heartbeat(
            UUID jobId,
            String workerId,
            JobStage stage,
            int progressPercent,
            int recordsProcessed,
            int recordsFailed
    ) {
        Optional<ProcessingJob> opt = jobRepository.findById(jobId);
        if (opt.isEmpty()) {
            return false;
        }
        ProcessingJob job = opt.get();
        if (job.getStatus() != JobStatus.RUNNING || !workerId.equals(job.getLockedBy())) {
            log.warn("Heartbeat rejected for job {} by worker {} (owner: {})", jobId, workerId, job.getLockedBy());
            return false;
        }
        job.setStage(stage);
        job.setProgressPercent(Math.max(0, Math.min(100, progressPercent)));
        job.setRecordsProcessed(recordsProcessed);
        job.setRecordsFailed(recordsFailed);
        job.setLastHeartbeatAt(Instant.now());
        jobRepository.save(job);
        return true;
    }

    @Transactional
    public void completeJob(UUID jobId, String workerId, int recordsProcessed, int recordsFailed) {
        ProcessingJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("Processing job not found: " + jobId));
        if (!workerId.equals(job.getLockedBy())) {
            throw new IllegalStateException("Worker " + workerId + " does not hold lease for job " + jobId);
        }
        Instant now = Instant.now();
        job.setStatus(JobStatus.COMPLETED);
        job.setStage(JobStage.COMPLETED);
        job.setProgressPercent(100);
        job.setRecordsProcessed(recordsProcessed);
        job.setRecordsFailed(recordsFailed);
        job.setLastHeartbeatAt(now);
        job.setCompletedAt(now);
        job.setLockedBy(null);
        job.setLockedAt(null);
        jobRepository.save(job);
    }

    @Transactional
    public ProcessingJob failJob(UUID jobId, String errorMessage) {
        ProcessingJob job = jobRepository.findById(jobId)
                .orElseThrow(() -> new IllegalArgumentException("Processing job not found: " + jobId));
        int nextRetry = job.getRetryCount() + 1;
        job.setRetryCount(nextRetry);
        job.setErrorMessage(errorMessage);
        job.setLockedBy(null);
        job.setLockedAt(null);

        if (nextRetry < job.getMaxRetries()) {
            long multiplier = 1L << Math.min(nextRetry - 1, 6);
            Duration backoff = BASE_RETRY_BACKOFF.multipliedBy(multiplier);
            job.setStatus(JobStatus.PENDING);
            job.setStage(JobStage.PENDING);
            job.setRetryAfter(Instant.now().plus(backoff));
        } else {
            job.setStatus(JobStatus.FAILED);
            job.setCompletedAt(Instant.now());
        }
        return jobRepository.save(job);
    }

    @Transactional
    public int reapStalledJobs(Duration heartbeatTimeout) {
        Instant staleBefore = Instant.now().minus(heartbeatTimeout);
        List<ProcessingJob> stalled = jobRepository.findStaleJobs(JobStatus.RUNNING, staleBefore);
        int reaped = 0;
        for (ProcessingJob job : stalled) {
            failJob(job.getId(), "Worker heartbeat expired after " + heartbeatTimeout.toSeconds() + "s");
            reaped++;
        }
        if (reaped > 0) {
            log.warn("Reaped {} stalled processing job(s)", reaped);
        }
        return reaped;
    }

    private boolean isPostgreSql() {
        String driver = environment.getProperty("spring.datasource.driver-class-name", "");
        return driver.contains("postgresql");
    }
}
