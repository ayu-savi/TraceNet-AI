package com.tracenet.api.dashboard;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse;
import com.tracenet.api.investigation.dto.DashboardSummaryResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.service.intelligence.WorkspaceIntelligenceService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private final WorkspaceIntelligenceService intelligenceService;

    public DashboardController(WorkspaceIntelligenceService intelligenceService) {
        this.intelligenceService = intelligenceService;
    }

    @GetMapping("/summary")
    public ResponseEntity<ApiResponse<DashboardSummaryResponse>> getSummary(
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        DashboardSummaryResponse summary = intelligenceService.getDashboardSummary(principal);
        return ResponseEntity.ok(ApiResponse.ok(summary));
    }

    @GetMapping("/intelligence")
    public ResponseEntity<ApiResponse<DashboardIntelligenceResponse>> getIntelligence(
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        DashboardIntelligenceResponse intelligence = intelligenceService.getDashboardIntelligence(principal);
        return ResponseEntity.ok(ApiResponse.ok(intelligence));
    }
}
