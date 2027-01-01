package com.tracenet.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.DuplicateResourceException;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.investigation.dto.*;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.investigation.*;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Year;
import java.time.ZoneOffset;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class InvestigationService {

    private final InvestigationRepository investigationRepository;
    private final InvestigationMemberRepository memberRepository;
    private final UserRepository userRepository;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public InvestigationService(
            InvestigationRepository investigationRepository,
            InvestigationMemberRepository memberRepository,
            UserRepository userRepository,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.memberRepository = memberRepository;
        this.userRepository = userRepository;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public InvestigationResponse createInvestigation(
            CreateInvestigationRequest request,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        int currentYear = Year.now(ZoneOffset.UTC).getValue();
        String referenceCode = generateNextReferenceCode(currentYear);
        InvestigationPriority priority = request.priority() != null
                ? request.priority()
                : InvestigationPriority.MEDIUM;

        Investigation investigation = new Investigation(
                referenceCode,
                request.title().trim(),
                request.description() != null ? request.description().trim() : null,
                InvestigationStatus.OPEN,
                priority,
                principal.getId(),
                request.incidentDate()
        );
        investigation = investigationRepository.save(investigation);

        InvestigationMember leadMember = new InvestigationMember(
                investigation.getId(),
                principal.getId(),
                InvestigationMemberRole.LEAD,
                principal.getId()
        );
        memberRepository.save(leadMember);

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("referenceCode", investigation.getReferenceCode());
        auditDetails.put("title", investigation.getTitle());
        auditDetails.put("priority", investigation.getPriority().name());
        writeAuditLog(
                principal.getId(),
                investigation.getId(),
                "INVESTIGATION_CREATED",
                "INVESTIGATION",
                investigation.getId().toString(),
                ipAddress,
                userAgent,
                auditDetails
        );

        List<MemberResponse> members = listMembersInternal(investigation.getId());
        return toDetailResponse(investigation, principal.getFullName(), members);
    }

    @Transactional(readOnly = true)
    public PagedResponse<InvestigationResponse> listInvestigations(
            InvestigationStatus status,
            InvestigationPriority priority,
            String search,
            int page,
            int size,
            UserPrincipal principal
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "updatedAt"));

        Specification<Investigation> spec = buildListSpec(status, priority, search, principal);
        Page<Investigation> result = investigationRepository.findAll(spec, pageable);

        List<InvestigationResponse> items = mapToSummaryResponses(result.getContent());
        return new PagedResponse<>(
                items,
                result.getNumber(),
                result.getSize(),
                result.getTotalElements(),
                result.getTotalPages(),
                result.isFirst(),
                result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public InvestigationResponse getInvestigation(UUID investigationId) {
        Investigation investigation = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        String leadName = userRepository.findById(investigation.getLeadInvestigatorId())
                .map(User::getFullName)
                .orElse("Unknown");
        List<MemberResponse> members = listMembersInternal(investigationId);

        return toDetailResponse(investigation, leadName, members);
    }

    @Transactional
    public InvestigationResponse updateInvestigation(
            UUID investigationId,
            UpdateInvestigationRequest request,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        Investigation investigation = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        // Enforce lifecycle integrity: archived cases must be explicitly reopened to OPEN before edits
        if (investigation.getStatus() == InvestigationStatus.ARCHIVED) {
            boolean reopening = request.status() == InvestigationStatus.OPEN;
            boolean hasOtherEdits = StringUtils.hasText(request.title())
                    || request.description() != null
                    || request.priority() != null
                    || request.incidentDate() != null;
            if (!reopening || hasOtherEdits) {
                throw new IllegalArgumentException(
                        "Archived investigations are read-only. Reopen by setting status to OPEN before modifying details."
                );
            }
        }

        Map<String, Object> changes = new LinkedHashMap<>();

        if (StringUtils.hasText(request.title())) {
            String trimmed = request.title().trim();
            investigation.setTitle(trimmed);
            changes.put("title", trimmed);
        }
        if (request.description() != null) {
            String trimmed = request.description().trim();
            investigation.setDescription(trimmed);
            changes.put("descriptionUpdated", true);
        }
        if (request.status() != null) {
            changes.put("previousStatus", investigation.getStatus().name());
            investigation.setStatus(request.status());
            changes.put("status", request.status().name());
        }
        if (request.priority() != null) {
            changes.put("previousPriority", investigation.getPriority().name());
            investigation.setPriority(request.priority());
            changes.put("priority", request.priority().name());
        }
        if (request.incidentDate() != null) {
            investigation.setIncidentDate(request.incidentDate());
            changes.put("incidentDate", request.incidentDate().toString());
        }

        investigation = investigationRepository.save(investigation);

        writeAuditLog(
                principal.getId(),
                investigation.getId(),
                "INVESTIGATION_UPDATED",
                "INVESTIGATION",
                investigation.getId().toString(),
                ipAddress,
                userAgent,
                changes
        );

        String leadName = userRepository.findById(investigation.getLeadInvestigatorId())
                .map(User::getFullName)
                .orElse("Unknown");
        List<MemberResponse> members = listMembersInternal(investigationId);
        return toDetailResponse(investigation, leadName, members);
    }

    @Transactional(readOnly = true)
    public List<MemberResponse> listMembers(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        return listMembersInternal(investigationId);
    }

    @Transactional
    public MemberResponse addMember(
            UUID investigationId,
            AddMemberRequest request,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }

        User targetUser = userRepository.findById(request.userId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found: " + request.userId()));

        if (memberRepository.existsByInvestigationIdAndUserId(investigationId, request.userId())) {
            throw new DuplicateResourceException("User is already a member of this investigation");
        }

        InvestigationMemberRole roleInCase = request.roleInCase() != null
                ? request.roleInCase()
                : InvestigationMemberRole.INVESTIGATOR;

        InvestigationMember member = new InvestigationMember(
                investigationId,
                targetUser.getId(),
                roleInCase,
                principal.getId()
        );
        member = memberRepository.save(member);

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("memberUserId", targetUser.getId().toString());
        auditDetails.put("memberUsername", targetUser.getUsername());
        auditDetails.put("roleInCase", roleInCase.name());
        writeAuditLog(
                principal.getId(),
                investigationId,
                "INVESTIGATION_MEMBER_ADDED",
                "INVESTIGATION_MEMBER",
                member.getId().toString(),
                ipAddress,
                userAgent,
                auditDetails
        );

        return toMemberResponse(member, targetUser);
    }

    @Transactional
    public void removeMember(
            UUID investigationId,
            UUID userId,
            UserPrincipal principal,
            String ipAddress,
            String userAgent
    ) {
        Investigation investigation = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        if (userId.equals(investigation.getLeadInvestigatorId())) {
            throw new IllegalArgumentException("Cannot remove the primary lead investigator from the investigation");
        }

        InvestigationMember member = memberRepository.findByInvestigationIdAndUserId(investigationId, userId)
                .orElseThrow(() -> new ResourceNotFoundException("Member not found in investigation: " + userId));

        memberRepository.delete(member);

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("removedUserId", userId.toString());
        auditDetails.put("removedRoleInCase", member.getRoleInCase().name());
        writeAuditLog(
                principal.getId(),
                investigationId,
                "INVESTIGATION_MEMBER_REMOVED",
                "INVESTIGATION_MEMBER",
                member.getId().toString(),
                ipAddress,
                userAgent,
                auditDetails
        );
    }

    @Transactional(readOnly = true)
    public DashboardSummaryResponse getDashboardSummary(UserPrincipal principal) {
        Specification<Investigation> accessSpec = buildAccessSpec(principal);

        long total = investigationRepository.count(accessSpec);
        long open = investigationRepository.count(accessSpec.and(statusSpec(InvestigationStatus.OPEN)));
        long active = investigationRepository.count(accessSpec.and(statusSpec(InvestigationStatus.ACTIVE)));
        long pendingReview = investigationRepository.count(accessSpec.and(statusSpec(InvestigationStatus.PENDING_REVIEW)));
        long closed = investigationRepository.count(accessSpec.and(statusSpec(InvestigationStatus.CLOSED)));

        Pageable recentPageable = PageRequest.of(0, 5, Sort.by(Sort.Direction.DESC, "updatedAt"));
        List<Investigation> recent = investigationRepository.findAll(accessSpec, recentPageable).getContent();

        return new DashboardSummaryResponse(
                total,
                open,
                active,
                pendingReview,
                closed,
                0L,
                0L,
                0L,
                mapToSummaryResponses(recent)
        );
    }

    public String generateNextReferenceCode(int year) {
        String prefix = String.format("CASE-%d-", year);
        int nextNumber = investigationRepository
                .findTopByReferenceCodeStartingWithOrderByReferenceCodeDesc(prefix)
                .map(Investigation::getReferenceCode)
                .filter(code -> code.startsWith(prefix))
                .map(code -> code.substring(prefix.length()))
                .map(suffix -> {
                    try {
                        return Integer.parseInt(suffix) + 1;
                    } catch (NumberFormatException ex) {
                        return 1;
                    }
                })
                .orElse(1);
        return String.format("%s%04d", prefix, nextNumber);
    }

    private Specification<Investigation> buildAccessSpec(UserPrincipal principal) {
        if (isAdmin(principal)) {
            return (root, query, cb) -> cb.conjunction();
        }
        return (root, query, cb) -> {
            Subquery<UUID> memberSubquery = query.subquery(UUID.class);
            Root<InvestigationMember> memberRoot = memberSubquery.from(InvestigationMember.class);
            memberSubquery.select(memberRoot.get("investigationId"))
                    .where(
                            cb.equal(memberRoot.get("investigationId"), root.get("id")),
                            cb.equal(memberRoot.get("userId"), principal.getId())
                    );
            return cb.or(
                    cb.equal(root.get("leadInvestigatorId"), principal.getId()),
                    cb.exists(memberSubquery)
            );
        };
    }

    private Specification<Investigation> buildListSpec(
            InvestigationStatus status,
            InvestigationPriority priority,
            String search,
            UserPrincipal principal
    ) {
        Specification<Investigation> spec = buildAccessSpec(principal);
        if (status != null) {
            spec = spec.and(statusSpec(status));
        }
        if (priority != null) {
            spec = spec.and((root, query, cb) -> cb.equal(root.get("priority"), priority));
        }
        if (StringUtils.hasText(search)) {
            String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
            spec = spec.and((root, query, cb) -> {
                Predicate titleMatch = cb.like(cb.lower(root.get("title")), pattern);
                Predicate refMatch = cb.like(cb.lower(root.get("referenceCode")), pattern);
                return cb.or(titleMatch, refMatch);
            });
        }
        return spec;
    }

    private Specification<Investigation> statusSpec(InvestigationStatus status) {
        return (root, query, cb) -> cb.equal(root.get("status"), status);
    }

    private boolean isAdmin(UserPrincipal principal) {
        return principal.getAuthorities().stream()
                .anyMatch(authority -> Role.ROLE_ADMIN.name().equals(authority.getAuthority()));
    }

    private List<InvestigationResponse> mapToSummaryResponses(List<Investigation> investigations) {
        if (investigations.isEmpty()) {
            return List.of();
        }

        Set<UUID> leadIds = investigations.stream()
                .map(Investigation::getLeadInvestigatorId)
                .collect(Collectors.toSet());
        Map<UUID, User> usersById = userRepository.findAllById(leadIds).stream()
                .collect(Collectors.toMap(User::getId, Function.identity()));

        List<UUID> invIds = investigations.stream()
                .map(Investigation::getId)
                .toList();
        Map<UUID, Long> memberCounts = new HashMap<>();
        for (Object[] row : memberRepository.countByInvestigationIds(invIds)) {
            memberCounts.put((UUID) row[0], (Long) row[1]);
        }

        return investigations.stream()
                .map(inv -> {
                    User lead = usersById.get(inv.getLeadInvestigatorId());
                    String leadName = lead != null ? lead.getFullName() : "Unknown";
                    long count = memberCounts.getOrDefault(inv.getId(), 0L);
                    return new InvestigationResponse(
                            inv.getId(),
                            inv.getReferenceCode(),
                            inv.getTitle(),
                            inv.getDescription(),
                            inv.getStatus(),
                            inv.getPriority(),
                            inv.getLeadInvestigatorId(),
                            leadName,
                            inv.getIncidentDate(),
                            count,
                            null,
                            inv.getCreatedAt(),
                            inv.getUpdatedAt()
                    );
                })
                .toList();
    }

    private List<MemberResponse> listMembersInternal(UUID investigationId) {
        List<InvestigationMember> members = memberRepository.findByInvestigationIdOrderByAssignedAtAsc(investigationId);
        if (members.isEmpty()) {
            return List.of();
        }
        Set<UUID> userIds = members.stream()
                .map(InvestigationMember::getUserId)
                .collect(Collectors.toSet());
        Map<UUID, User> usersById = userRepository.findAllById(userIds).stream()
                .collect(Collectors.toMap(User::getId, Function.identity()));

        return members.stream()
                .map(member -> toMemberResponse(member, usersById.get(member.getUserId())))
                .toList();
    }

    private MemberResponse toMemberResponse(InvestigationMember member, User user) {
        return new MemberResponse(
                member.getId(),
                member.getInvestigationId(),
                member.getUserId(),
                user != null ? user.getUsername() : "unknown",
                user != null ? user.getFullName() : "Unknown",
                user != null ? user.getEmail() : "",
                member.getRoleInCase(),
                member.getAddedById(),
                member.getAssignedAt()
        );
    }

    private InvestigationResponse toDetailResponse(
            Investigation inv,
            String leadInvestigatorName,
            List<MemberResponse> members
    ) {
        return new InvestigationResponse(
                inv.getId(),
                inv.getReferenceCode(),
                inv.getTitle(),
                inv.getDescription(),
                inv.getStatus(),
                inv.getPriority(),
                inv.getLeadInvestigatorId(),
                leadInvestigatorName,
                inv.getIncidentDate(),
                members.size(),
                members,
                inv.getCreatedAt(),
                inv.getUpdatedAt()
        );
    }

    private void writeAuditLog(
            UUID actorUserId,
            UUID investigationId,
            String action,
            String resourceType,
            String resourceId,
            String ipAddress,
            String userAgent,
            Map<String, Object> details
    ) {
        String jsonDetails;
        try {
            jsonDetails = objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
        auditLogRepository.save(new AuditLog(
                actorUserId,
                investigationId,
                action,
                resourceType,
                resourceId,
                ipAddress,
                userAgent,
                jsonDetails
        ));
    }
}
