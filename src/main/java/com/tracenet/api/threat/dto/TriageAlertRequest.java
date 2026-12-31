package com.tracenet.api.threat.dto;

import com.tracenet.domain.alert.AlertStatus;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record TriageAlertRequest(
        @NotNull(message = "Target alert status is required")
        AlertStatus status,

        @Size(max = 2000, message = "Triage notes must not exceed 2000 characters")
        String triageNotes
) {
}
