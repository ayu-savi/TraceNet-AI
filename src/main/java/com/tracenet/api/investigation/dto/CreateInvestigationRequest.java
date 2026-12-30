package com.tracenet.api.investigation.dto;

import com.tracenet.domain.investigation.InvestigationPriority;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record CreateInvestigationRequest(
        @NotBlank(message = "Investigation title is required")
        @Size(max = 255, message = "Title must not exceed 255 characters")
        String title,

        @Size(max = 5000, message = "Description must not exceed 5000 characters")
        String description,

        InvestigationPriority priority,

        Instant incidentDate
) {
}
