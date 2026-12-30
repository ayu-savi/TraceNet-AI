package com.tracenet.auth;

import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationMemberRepository;
import com.tracenet.domain.investigation.InvestigationMemberRole;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class InvestigationAccessEvaluatorTest {

    @Mock
    private InvestigationRepository investigationRepository;

    @Mock
    private InvestigationMemberRepository memberRepository;

    private InvestigationAccessEvaluator evaluator;

    private UUID investigationId;
    private UUID leadId;
    private UUID memberId;
    private UUID outsiderId;
    private Investigation investigation;

    @BeforeEach
    void setUp() {
        evaluator = new InvestigationAccessEvaluator(investigationRepository, memberRepository);
        investigationId = UUID.randomUUID();
        leadId = UUID.randomUUID();
        memberId = UUID.randomUUID();
        outsiderId = UUID.randomUUID();

        investigation = new Investigation(
                "CASE-2026-0001",
                "Test Case",
                "Description",
                InvestigationStatus.OPEN,
                InvestigationPriority.HIGH,
                leadId,
                null
        );
        investigation.setId(investigationId);
    }

    @Test
    @DisplayName("Should grant admin full access and manage rights")
    void shouldAllowAdminAccessAndManage() {
        UserPrincipal admin = principal(UUID.randomUUID(), Role.ROLE_ADMIN);

        assertThat(evaluator.hasAccess(investigationId, admin)).isTrue();
        assertThat(evaluator.canManage(investigationId, admin)).isTrue();
    }

    @Test
    @DisplayName("Should grant lead investigator access and manage rights")
    void shouldAllowLeadAccessAndManage() {
        UserPrincipal lead = principal(leadId, Role.ROLE_INVESTIGATOR);
        when(investigationRepository.findById(investigationId)).thenReturn(Optional.of(investigation));

        assertThat(evaluator.hasAccess(investigationId, lead)).isTrue();
        assertThat(evaluator.canManage(investigationId, lead)).isTrue();
    }

    @Test
    @DisplayName("Should allow standard member read access but deny manage rights")
    void shouldAllowMemberAccessButDenyManage() {
        UserPrincipal member = principal(memberId, Role.ROLE_INVESTIGATOR);
        when(investigationRepository.findById(investigationId)).thenReturn(Optional.of(investigation));
        when(memberRepository.existsByInvestigationIdAndUserId(investigationId, memberId)).thenReturn(true);
        when(memberRepository.existsByInvestigationIdAndUserIdAndRoleInCase(
                investigationId, memberId, InvestigationMemberRole.LEAD)).thenReturn(false);

        assertThat(evaluator.hasAccess(investigationId, member)).isTrue();
        assertThat(evaluator.canManage(investigationId, member)).isFalse();
    }

    @Test
    @DisplayName("Should allow member with LEAD case role to manage investigation")
    void shouldAllowLeadMemberRoleToManage() {
        UserPrincipal coLead = principal(memberId, Role.ROLE_LEAD_INVESTIGATOR);
        when(investigationRepository.findById(investigationId)).thenReturn(Optional.of(investigation));
        when(memberRepository.existsByInvestigationIdAndUserIdAndRoleInCase(
                investigationId, memberId, InvestigationMemberRole.LEAD)).thenReturn(true);

        assertThat(evaluator.canManage(investigationId, coLead)).isTrue();
    }

    @Test
    @DisplayName("Should deny outsider and null inputs")
    void shouldDenyOutsiderAndNullInputs() {
        UserPrincipal outsider = principal(outsiderId, Role.ROLE_INVESTIGATOR);
        when(investigationRepository.findById(investigationId)).thenReturn(Optional.of(investigation));
        when(memberRepository.existsByInvestigationIdAndUserId(investigationId, outsiderId)).thenReturn(false);
        when(memberRepository.existsByInvestigationIdAndUserIdAndRoleInCase(
                investigationId, outsiderId, InvestigationMemberRole.LEAD)).thenReturn(false);

        assertThat(evaluator.hasAccess(investigationId, outsider)).isFalse();
        assertThat(evaluator.canManage(investigationId, outsider)).isFalse();
        assertThat(evaluator.hasAccess(null, outsider)).isFalse();
        assertThat(evaluator.hasAccess(investigationId, null)).isFalse();
        assertThat(evaluator.canManage(null, outsider)).isFalse();
        assertThat(evaluator.canManage(investigationId, null)).isFalse();
    }

    private UserPrincipal principal(UUID id, Role role) {
        User user = new User("user_" + id.toString().substring(0, 6), id + "@tracenet.ai", "hash", "Test User", role);
        user.setId(id);
        return UserPrincipal.create(user);
    }
}
