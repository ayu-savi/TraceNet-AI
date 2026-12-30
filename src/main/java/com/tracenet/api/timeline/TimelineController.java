package com.tracenet.api.timeline;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.timeline.dto.TimelineResponse;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.service.timeline.TimelineReconstructionService;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/timeline")
public class TimelineController {

    private final TimelineReconstructionService timelineService;

    public TimelineController(TimelineReconstructionService timelineService) {
        this.timelineService = timelineService;
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<TimelineResponse>> getTimeline(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant startUtc,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant endUtc,
            @RequestParam(required = false) Set<EventCategory> categories,
            @RequestParam(required = false) Set<EventSeverity> severities,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "100") int size
    ) {
        TimelineResponse timeline = timelineService.buildTimeline(
                investigationId, startUtc, endUtc, categories, severities, search, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(timeline));
    }
}
