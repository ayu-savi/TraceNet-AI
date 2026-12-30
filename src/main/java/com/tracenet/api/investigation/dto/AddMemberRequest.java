package com.tracenet.api.investigation.dto;

import com.tracenet.domain.investigation.InvestigationMemberRole;
import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record AddMemberRequest(
        @NotNull(message = "User ID is required")
        UUID userId,

        InvestigationMemberRole roleInCase
) {
}
