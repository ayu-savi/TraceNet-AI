package com.tracenet.api.report;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.report.dto.GenerateReportRequest;
import com.tracenet.api.report.dto.ReportResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.report.ReportType;
import com.tracenet.service.report.ReportGenerationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/investigations/{investigationId}/reports")
public class ReportController {

    private final ReportGenerationService reportService;

    public ReportController(ReportGenerationService reportService) {
        this.reportService = reportService;
    }

    @PostMapping("/generate")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<ReportResponse>> generateReport(
            @PathVariable UUID investigationId,
            @Valid @RequestBody(required = false) GenerateReportRequest request,
            @AuthenticationPrincipal UserPrincipal principal,
            HttpServletRequest servletRequest
    ) {
        ReportType type = request != null ? request.reportType() : ReportType.EXECUTIVE_SUMMARY;
        String title = request != null ? request.title() : null;
        ReportResponse report = reportService.generateReport(
                investigationId,
                type,
                title,
                principal.getId(),
                servletRequest.getRemoteAddr(),
                servletRequest.getHeader("User-Agent")
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(report));
    }

    @GetMapping
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<ApiResponse<List<ReportResponse>>> listReports(
            @PathVariable UUID investigationId
    ) {
        return ResponseEntity.ok(ApiResponse.ok(reportService.listReports(investigationId)));
    }

    @GetMapping("/{reportId}/download")
    @PreAuthorize("@investigationAccessEvaluator.hasAccess(#investigationId, principal)")
    public ResponseEntity<byte[]> downloadReport(
            @PathVariable UUID investigationId,
            @PathVariable UUID reportId
    ) {
        ReportGenerationService.DownloadedReport downloaded = reportService.downloadReport(investigationId, reportId);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + downloaded.fileName() + "\"")
                .header("X-Content-SHA256", downloaded.sha256Hash())
                .body(downloaded.content());
    }
}
