package com.tracenet.api.evidence.dto;

import com.tracenet.domain.evidence.JobStage;
import com.tracenet.domain.evidence.JobStatus;

import java.time.Instant;
import java.util.UUID;

public record ProcessingJobResponse(
        UUID id,
        UUID evidenceId,
        JobStage stage,
        JobStatus status,
        int progressPercent,
        int recordsProcessed,
        int recordsFailed,
        String errorMessage,
        Instant startedAt,
        Instant completedAt
) {
}
