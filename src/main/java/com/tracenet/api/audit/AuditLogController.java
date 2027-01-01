package com.tracenet.api.audit;

import com.tracenet.api.audit.dto.AuditLogResponse;
import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.service.audit.AuditLogService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class AuditLogController {

    private final AuditLogService auditLogService;

    public AuditLogController(AuditLogService auditLogService) {
        this.auditLogService = auditLogService;
    }

    @GetMapping("/audit-logs")
    @PreAuthorize("hasAnyRole('ADMIN', 'AUDITOR')")
    public ResponseEntity<ApiResponse<PagedResponse<AuditLogResponse>>> listSystemAuditLogs(
            @RequestParam(required = false) UUID investigationId,
            @RequestParam(required = false) UUID userId,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String resourceType,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        PagedResponse<AuditLogResponse> response = auditLogService.listAuditLogs(
                investigationId, userId, action, resourceType, search, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }

    @GetMapping("/investigations/{investigationId}/audit-logs")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<PagedResponse<AuditLogResponse>>> listInvestigationAuditLogs(
            @PathVariable UUID investigationId,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String resourceType,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        PagedResponse<AuditLogResponse> response = auditLogService.listAuditLogs(
                investigationId, null, action, resourceType, search, page, size
        );
        return ResponseEntity.ok(ApiResponse.ok(response));
    }
}
