package com.tracenet.api.evidence;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.evidence.dto.EvidenceResponse;
import com.tracenet.api.evidence.dto.ProcessingJobResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.service.evidence.EvidenceService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/evidence")
public class EvidenceController {

    private final EvidenceService evidenceService;

    public EvidenceController(EvidenceService evidenceService) {
        this.evidenceService = evidenceService;
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<EvidenceResponse>> uploadEvidence(
            @PathVariable UUID investigationId,
            @RequestParam("file") MultipartFile file,
            @RequestParam(value = "fileType", required = false) EvidenceFileType fileType,
            @RequestParam(value = "sourceAttribution", required = false) String sourceAttribution,
            @RequestParam(value = "description", required = false) String description,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        EvidenceResponse response = evidenceService.uploadEvidence(
                investigationId,
                file,
                fileType,
                sourceAttribution,
                description,
                principal,
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(ApiResponse.ok(response));
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<EvidenceResponse>>> listEvidence(
            @PathVariable UUID investigationId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        PagedResponse<EvidenceResponse> response = evidenceService.listEvidence(investigationId, page, size);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/{evidenceId}")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<EvidenceResponse>> getEvidence(
            @PathVariable UUID investigationId,
            @PathVariable UUID evidenceId
    ) {
        EvidenceResponse response = evidenceService.getEvidence(investigationId, evidenceId);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/{evidenceId}/jobs")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<ProcessingJobResponse>>> listJobs(
            @PathVariable UUID investigationId,
            @PathVariable UUID evidenceId
    ) {
        List<ProcessingJobResponse> response = evidenceService.listJobs(investigationId, evidenceId);
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
