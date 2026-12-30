package com.tracenet.api.event;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.service.evidence.EvidenceService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/events")
public class EventController {

    private final EvidenceService evidenceService;

    public EventController(EvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<ForensicEventResponse>>> listEvents(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) UUID evidenceId,
            @RequestParam(required = false) EventCategory category,
            @RequestParam(required = false) EventSeverity severity,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size
    ) {
        PagedResponse<ForensicEventResponse> response = evidenceService.listEvents(
                investigationId,
                evidenceId,
                category,
                severity,
                search,
                page,
                size
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/{eventId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<ForensicEventResponse>> getEvent(
            @PathVariable UUID investigationId,
            @PathVariable UUID eventId
    ) {
        ForensicEventResponse response = evidenceService.getEvent(investigationId, eventId);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
