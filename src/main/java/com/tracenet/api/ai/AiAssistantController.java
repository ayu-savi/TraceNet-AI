package com.tracenet.api.ai;

import com.tracenet.api.ai.dto.*;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.*;
import com.tracenet.api.common.ApiResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.service.ai.AiAssistantService;
import com.tracenet.service.ai.AiInvestigationIntelligenceService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/assistant")
public class AiAssistantController {

    private final AiAssistantService assistantService;
    private AiInvestigationIntelligenceService intelligenceService;

    public AiAssistantController(AiAssistantService assistantService) {
        this.assistantService = assistantService;
    }

    @Autowired(required = false)
    public void setIntelligenceService(AiInvestigationIntelligenceService intelligenceService) {
        this.intelligenceService = intelligenceService;
    }

    @GetMapping("/conversations")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<AiConversationResponse>>> listConversations(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(assistantService.listConversations(investigationId)));
    }

    @PostMapping("/conversations")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AiConversationResponse>> createConversation(
            @PathVariable UUID investigationId,
            @Valid @RequestBody(required = false) CreateConversationRequest request,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        String title = request != null ? request.title() : null;
        AiConversationResponse created = assistantService.createConversation(
                investigationId, principal.getId(), title
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(created));
    }

    @GetMapping("/conversations/{conversationId}/messages")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<AiMessageResponse>>> listMessages(
            @PathVariable UUID investigationId,
            @PathVariable UUID conversationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(
                assistantService.listMessages(investigationId, conversationId)
        ));
    }

    @PostMapping("/conversations/{conversationId}/messages")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AiMessageResponse>> sendMessage(
            @PathVariable UUID investigationId,
            @PathVariable UUID conversationId,
            @Valid @RequestBody SendMessageRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        AiMessageResponse response = assistantService.sendMessage(
                investigationId,
                conversationId,
                principal.getId(),
                request.content(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/status")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AiProviderStatusDto>> getProviderStatus(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(intelligenceService.getStatus(investigationId)));
    }

    @GetMapping("/summary")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<InvestigationSummaryBriefDto>> getSummaryBrief(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(intelligenceService.generateSummary(investigationId)));
    }

    @GetMapping("/narrative")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AttackNarrativeDto>> getAttackNarrative(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(intelligenceService.generateAttackNarrative(investigationId)));
    }

    @GetMapping("/recommendations")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<AiRecommendationDto>>> getRecommendations(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(intelligenceService.getRecommendations(investigationId)));
    }

    @GetMapping("/hypotheses")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<AiHypothesisDto>>> listHypotheses(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(intelligenceService.listHypotheses(investigationId)));
    }

    @PostMapping("/hypotheses/generate")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<GenerateHypothesesResponse>> generateHypotheses(
            @PathVariable UUID investigationId,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        return ResponseEntity.ok(ApiResponse.ok(
                intelligenceService.generateHypotheses(investigationId, principal.getId())
        ));
    }

    @PatchMapping("/hypotheses/{hypothesisId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<AiHypothesisDto>> reviewHypothesis(
            @PathVariable UUID investigationId,
            @PathVariable UUID hypothesisId,
            @Valid @RequestBody ReviewHypothesisRequest request,
            @AuthenticationPrincipal UserPrincipal principal
    ) {
        return ResponseEntity.ok(ApiResponse.ok(
                intelligenceService.reviewHypothesis(investigationId, hypothesisId, request, principal.getId())
        ));
    }
}
