package com.tracenet.api.timeline.dto;

import com.tracenet.api.event.dto.ForensicEventResponse;

import java.util.List;

public record TimelineResponse(
        List<ForensicEventResponse> events,
        List<TimelineBucketDto> buckets,
        List<TimelineMilestoneDto> milestones,
        long totalEvents,
        int page,
        int size
) {
}
