package com.tracenet.api.dashboard;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.investigation.dto.DashboardSummaryResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.service.InvestigationService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private final InvestigationService investigationService;

    public DashboardController(InvestigationService investigationService) {
        this.investigationService = investigationService;
    }

    @GetMapping("/summary")
    public ResponseEntity<ApiResponse<DashboardSummaryResponse>> getSummary(
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        DashboardSummaryResponse summary = investigationService.getDashboardSummary(principal);
        return ResponseEntity.ok(ApiResponse.ok(summary));
    }
}
