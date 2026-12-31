package com.tracenet.api.report.dto;

import com.tracenet.domain.report.ReportType;
import jakarta.validation.constraints.Size;

public record GenerateReportRequest(
        ReportType reportType,

        @Size(max = 255, message = "Title must not exceed 255 characters")
        String title
) {
}
