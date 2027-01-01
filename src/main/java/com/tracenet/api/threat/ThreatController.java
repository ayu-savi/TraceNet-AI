package com.tracenet.api.threat;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.threat.dto.*;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.service.threat.ThreatAssessmentService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}")
public class ThreatController {

    private final ThreatAssessmentService threatService;

    public ThreatController(ThreatAssessmentService threatService) {
        this.threatService = threatService;
    }

    @PostMapping("/threats/assess")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<ThreatAssessmentSummaryResponse>> assess(
            @PathVariable UUID investigationId,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        ThreatAssessmentSummaryResponse summary = threatService.assessInvestigation(
                investigationId,
                principal.getId(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(summary));
    }

    @GetMapping("/threats/summary")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<ThreatAssessmentSummaryResponse>> getSummary(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(threatService.getSummary(investigationId)));
    }

    @GetMapping("/threats/mitre")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<MitreSummaryResponse>> getMitreSummary(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(threatService.getMitreSummary(investigationId)));
    }

    @GetMapping("/alerts")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<AlertResponse>>> listAlerts(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) AlertStatus status,
            @RequestParam(required = false) AlertSeverity severity,
            @RequestParam(required = false) String ruleCode,
            @RequestParam(required = false) String mitreTechniqueId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        PagedResponse<AlertResponse> alerts = threatService.listAlerts(
                investigationId, status, severity, ruleCode, mitreTechniqueId, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(alerts));
    }

    @GetMapping("/alerts/{alertId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AlertResponse>> getAlert(
            @PathVariable UUID investigationId,
            @PathVariable UUID alertId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(threatService.getAlert(investigationId, alertId)));
    }

    @GetMapping("/alerts/{alertId}/evidence")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<ForensicEventResponse>>> getAlertEvidence(
            @PathVariable UUID investigationId,
            @PathVariable UUID alertId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(threatService.getAlertEvidence(investigationId, alertId)));
    }

    @PatchMapping("/alerts/{alertId}/triage")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AlertResponse>> triageAlert(
            @PathVariable UUID investigationId,
            @PathVariable UUID alertId,
            @Valid @RequestBody TriageAlertRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        AlertResponse updated = threatService.triageAlert(
                investigationId,
                alertId,
                request,
                principal.getId(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(updated));
    }
}
