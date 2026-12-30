package com.tracenet.api.timeline.dto;

import java.time.Instant;

public record TimelineBucketDto(
        Instant bucketStartUtc,
        Instant bucketEndUtc,
        long count,
        long criticalCount,
        long highCount
) {
}
