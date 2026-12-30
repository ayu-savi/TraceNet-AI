package com.tracenet.api.investigation.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record InvestigationResponse(
        UUID id,
        String referenceCode,
        String title,
        String description,
        InvestigationStatus status,
        InvestigationPriority priority,
        UUID leadInvestigatorId,
        String leadInvestigatorName,
        Instant incidentDate,
        long memberCount,
        List<MemberResponse> members,
        Instant createdAt,
        Instant updatedAt
) {
}
