package com.tracenet.api.investigation.dto;

import com.tracenet.domain.investigation.InvestigationMemberRole;

import java.time.Instant;
import java.util.UUID;

public record MemberResponse(
        UUID id,
        UUID investigationId,
        UUID userId,
        String username,
        String fullName,
        String email,
        InvestigationMemberRole roleInCase,
        UUID addedById,
        Instant assignedAt
) {
}
