package com.tracenet.api.investigation;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.intelligence.dto.InvestigationOverviewResponse;
import com.tracenet.api.investigation.dto.*;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.service.InvestigationService;
import com.tracenet.service.intelligence.WorkspaceIntelligenceService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations")
public class InvestigationController {

    private final InvestigationService investigationService;
    private final WorkspaceIntelligenceService intelligenceService;

    public InvestigationController(
            InvestigationService investigationService,
            WorkspaceIntelligenceService intelligenceService
    ) {
        this.investigationService = investigationService;
        this.intelligenceService = intelligenceService;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<PagedResponse<InvestigationResponse>>> listInvestigations(
            @RequestParam(required = false) InvestigationStatus status,
            @RequestParam(required = false) InvestigationPriority priority,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        PagedResponse<InvestigationResponse> response = investigationService.listInvestigations(
                status,
                priority,
                search,
                page,
                size,
                principal
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'LEAD_INVESTIGATOR', 'INVESTIGATOR')")
    public ResponseEntity<ApiResponse<InvestigationResponse>> createInvestigation(
            @Valid @RequestBody CreateInvestigationRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        InvestigationResponse created = investigationService.createInvestigation(
                request,
                principal,
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/{id}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#id, principal)")
    public ResponseEntity<ApiResponse<InvestigationResponse>> getInvestigation(@PathVariable UUID id) {
        InvestigationResponse response = investigationService.getInvestigation(id);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/{id}/overview")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#id, principal)")
    public ResponseEntity<ApiResponse<InvestigationOverviewResponse>> getInvestigationOverview(@PathVariable UUID id) {
        InvestigationOverviewResponse overview = intelligenceService.getInvestigationOverview(id);
        return ResponseEntity.ok(ApiResponse.ok(overview));
    }

    @PutMapping("/{id}")
    @PreAuthorize("@investigationAccessEvaluator.canManage(#id, principal)")
    public ResponseEntity<ApiResponse<InvestigationResponse>> updateInvestigation(
            @PathVariable UUID id,
            @Valid @RequestBody UpdateInvestigationRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        InvestigationResponse updated = investigationService.updateInvestigation(
                id,
                request,
                principal,
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(updated));
    }

    @GetMapping("/{id}/members")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#id, principal)")
    public ResponseEntity<ApiResponse<List<MemberResponse>>> listMembers(@PathVariable UUID id) {
        List<MemberResponse> members = investigationService.listMembers(id);
        return ResponseEntity.ok(ApiResponse.ok(members));
    }

    @PostMapping("/{id}/members")
    @PreAuthorize("@investigationAccessEvaluator.canManage(#id, principal)")
    public ResponseEntity<ApiResponse<MemberResponse>> addMember(
            @PathVariable UUID id,
            @Valid @RequestBody AddMemberRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        MemberResponse member = investigationService.addMember(
                id,
                request,
                principal,
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(member));
    }

    @DeleteMapping("/{id}/members/{userId}")
    @PreAuthorize("@investigationAccessEvaluator.canManage(#id, principal)")
    public ResponseEntity<ApiResponse<Void>> removeMember(
            @PathVariable UUID id,
            @PathVariable UUID userId,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        investigationService.removeMember(
                id,
                userId,
                principal,
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(null));
    }
}
