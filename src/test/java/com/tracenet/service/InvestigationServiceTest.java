package com.tracenet.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.DuplicateResourceException;
import com.tracenet.api.investigation.dto.AddMemberRequest;
import com.tracenet.api.investigation.dto.CreateInvestigationRequest;
import com.tracenet.api.investigation.dto.DashboardSummaryResponse;
import com.tracenet.api.investigation.dto.InvestigationResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.investigation.*;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class InvestigationServiceTest {

    @Mock
    private InvestigationRepository investigationRepository;

    @Mock
    private InvestigationMemberRepository memberRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private AuditLogRepository auditLogRepository;

    private InvestigationService service;
    private User creator;
    private UserPrincipal creatorPrincipal;

    @BeforeEach
    void setUp() {
        service = new InvestigationService(
                investigationRepository,
                memberRepository,
                userRepository,
                auditLogRepository,
                new ObjectMapper()
        );
        creator = new User("lead_user", "lead@tracenet.ai", "hash", "Lead Analyst", Role.ROLE_INVESTIGATOR);
        creator.setId(UUID.randomUUID());
        creatorPrincipal = UserPrincipal.create(creator);
    }

    @Test
    @DisplayName("Should generate sequential CASE-YYYY-XXXX reference codes")
    void shouldGenerateSequentialReferenceCodes() {
        when(investigationRepository.findTopByReferenceCodeStartingWithOrderByReferenceCodeDesc("CASE-2026-"))
                .thenReturn(Optional.empty());
        assertThat(service.generateNextReferenceCode(2026)).isEqualTo("CASE-2026-0001");

        Investigation existing = new Investigation(
                "CASE-2026-0042", "Existing", null,
                InvestigationStatus.OPEN, InvestigationPriority.MEDIUM, creator.getId(), null
        );
        when(investigationRepository.findTopByReferenceCodeStartingWithOrderByReferenceCodeDesc("CASE-2026-"))
                .thenReturn(Optional.of(existing));
        assertThat(service.generateNextReferenceCode(2026)).isEqualTo("CASE-2026-0043");
    }

    @Test
    @DisplayName("Should create investigation, assign creator as LEAD, and record audit log")
    void shouldCreateInvestigationWithLeadMemberAndAudit() {
        when(investigationRepository.findTopByReferenceCodeStartingWithOrderByReferenceCodeDesc(anyString()))
                .thenReturn(Optional.empty());
        when(investigationRepository.save(any(Investigation.class))).thenAnswer(inv -> {
            Investigation saved = inv.getArgument(0);
            saved.setId(UUID.randomUUID());
            return saved;
        });
        when(memberRepository.save(any(InvestigationMember.class))).thenAnswer(inv -> {
            InvestigationMember saved = inv.getArgument(0);
            saved.setId(UUID.randomUUID());
            return saved;
        });
        when(memberRepository.findByInvestigationIdOrderByAssignedAtAsc(any(UUID.class))).thenReturn(List.of());

        CreateInvestigationRequest request = new CreateInvestigationRequest(
                "Operation Nightfall",
                "Investigate suspicious SSH logins",
                InvestigationPriority.HIGH,
                null
        );

        InvestigationResponse response = service.createInvestigation(request, creatorPrincipal, "127.0.0.1", "JUnit");

        assertThat(response.referenceCode()).matches("CASE-\\d{4}-0001");
        assertThat(response.title()).isEqualTo("Operation Nightfall");
        assertThat(response.status()).isEqualTo(InvestigationStatus.OPEN);
        assertThat(response.priority()).isEqualTo(InvestigationPriority.HIGH);
        assertThat(response.leadInvestigatorId()).isEqualTo(creator.getId());

        ArgumentCaptor<InvestigationMember> memberCaptor = ArgumentCaptor.forClass(InvestigationMember.class);
        verify(memberRepository).save(memberCaptor.capture());
        assertThat(memberCaptor.getValue().getRoleInCase()).isEqualTo(InvestigationMemberRole.LEAD);
        assertThat(memberCaptor.getValue().getUserId()).isEqualTo(creator.getId());

        ArgumentCaptor<AuditLog> auditCaptor = ArgumentCaptor.forClass(AuditLog.class);
        verify(auditLogRepository).save(auditCaptor.capture());
        assertThat(auditCaptor.getValue().getAction()).isEqualTo("INVESTIGATION_CREATED");
        assertThat(auditCaptor.getValue().getDetails()).contains("Operation Nightfall");
    }

    @Test
    @DisplayName("Should reject duplicate investigation member assignment")
    void shouldRejectDuplicateMember() {
        UUID invId = UUID.randomUUID();
        UUID targetUserId = UUID.randomUUID();
        User target = new User("analyst", "analyst@tracenet.ai", "hash", "Analyst", Role.ROLE_INVESTIGATOR);
        target.setId(targetUserId);

        when(investigationRepository.existsById(invId)).thenReturn(true);
        when(userRepository.findById(targetUserId)).thenReturn(Optional.of(target));
        when(memberRepository.existsByInvestigationIdAndUserId(invId, targetUserId)).thenReturn(true);

        AddMemberRequest request = new AddMemberRequest(targetUserId, InvestigationMemberRole.ANALYST);

        assertThatThrownBy(() -> service.addMember(invId, request, creatorPrincipal, "127.0.0.1", "JUnit"))
                .isInstanceOf(DuplicateResourceException.class);
        verify(memberRepository, never()).save(any());
    }

    @Test
    @DisplayName("Should prevent removing the primary lead investigator")
    void shouldPreventRemovingLeadInvestigator() {
        UUID invId = UUID.randomUUID();
        Investigation investigation = new Investigation(
                "CASE-2026-0001", "Case", null,
                InvestigationStatus.OPEN, InvestigationPriority.MEDIUM, creator.getId(), null
        );
        investigation.setId(invId);

        when(investigationRepository.findById(invId)).thenReturn(Optional.of(investigation));

        assertThatThrownBy(() -> service.removeMember(invId, creator.getId(), creatorPrincipal, "127.0.0.1", "JUnit"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("lead investigator");
        verify(memberRepository, never()).delete(any());
    }

    @Test
    @DisplayName("Should aggregate scoped dashboard summary counts")
    @SuppressWarnings("unchecked")
    void shouldAggregateDashboardSummary() {
        when(investigationRepository.count(any(Specification.class)))
                .thenReturn(5L, 2L, 1L, 1L, 1L);
        when(investigationRepository.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of()));

        DashboardSummaryResponse summary = service.getDashboardSummary(creatorPrincipal);

        assertThat(summary.totalInvestigations()).isEqualTo(5L);
        assertThat(summary.openInvestigations()).isEqualTo(2L);
        assertThat(summary.activeInvestigations()).isEqualTo(1L);
        assertThat(summary.pendingReviewInvestigations()).isEqualTo(1L);
        assertThat(summary.closedInvestigations()).isEqualTo(1L);
        assertThat(summary.recentInvestigations()).isEmpty();
    }
}
