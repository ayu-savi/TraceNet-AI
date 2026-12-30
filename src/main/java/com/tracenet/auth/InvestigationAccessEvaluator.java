package com.tracenet.auth;

import com.tracenet.domain.investigation.InvestigationMemberRepository;
import com.tracenet.domain.investigation.InvestigationMemberRole;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.user.Role;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component("investigationAccessEvaluator")
public class InvestigationAccessEvaluator {

    private final InvestigationRepository investigationRepository;
    private final InvestigationMemberRepository memberRepository;

    public InvestigationAccessEvaluator(
            InvestigationRepository investigationRepository,
            InvestigationMemberRepository memberRepository
    ) {
        this.investigationRepository = investigationRepository;
        this.memberRepository = memberRepository;
    }

    public boolean hasAccess(UUID investigationId, UserPrincipal principal) {
        if (investigationId == null || principal == null) {
            return false;
        }
        if (isAdmin(principal)) {
            return true;
        }
        return isLeadInvestigator(investigationId, principal.getId())
                || memberRepository.existsByInvestigationIdAndUserId(investigationId, principal.getId());
    }

    public boolean canManage(UUID investigationId, UserPrincipal principal) {
        if (investigationId == null || principal == null) {
            return false;
        }
        if (isAdmin(principal)) {
            return true;
        }
        return isLeadInvestigator(investigationId, principal.getId())
                || memberRepository.existsByInvestigationIdAndUserIdAndRoleInCase(
                        investigationId,
                        principal.getId(),
                        InvestigationMemberRole.LEAD
                );
    }

    public boolean isAdmin(UserPrincipal principal) {
        if (principal == null) {
            return false;
        }
        return principal.getAuthorities().stream()
                .anyMatch(authority -> Role.ROLE_ADMIN.name().equals(authority.getAuthority()));
    }

    private boolean isLeadInvestigator(UUID investigationId, UUID userId) {
        return investigationRepository.findById(investigationId)
                .map(investigation -> userId.equals(investigation.getLeadInvestigatorId()))
                .orElse(false);
    }
}
