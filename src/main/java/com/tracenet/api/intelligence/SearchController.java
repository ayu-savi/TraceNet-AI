package com.tracenet.api.intelligence;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.intelligence.dto.GlobalSearchResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.service.intelligence.WorkspaceIntelligenceService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/search")
public class SearchController {

    private final WorkspaceIntelligenceService intelligenceService;

    public SearchController(WorkspaceIntelligenceService intelligenceService) {
        this.intelligenceService = intelligenceService;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<GlobalSearchResponse>> search(
            @RequestParam(name = "q", defaultValue = "") String query,
            @RequestParam(defaultValue = "6") int limit,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        GlobalSearchResponse response = intelligenceService.globalSearch(principal, query, limit);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
