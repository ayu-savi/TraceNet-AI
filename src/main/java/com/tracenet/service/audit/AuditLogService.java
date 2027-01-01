package com.tracenet.service.audit;

import com.tracenet.api.audit.dto.AuditLogResponse;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;
    private final UserRepository userRepository;

    public AuditLogService(AuditLogRepository auditLogRepository, UserRepository userRepository) {
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public PagedResponse<AuditLogResponse> listAuditLogs(
            UUID investigationId,
            UUID userId,
            String action,
            String resourceType,
            String search,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "createdAt"));

        Specification<AuditLog> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (investigationId != null) {
                predicates.add(cb.equal(root.get("investigationId"), investigationId));
            }
            if (userId != null) {
                predicates.add(cb.equal(root.get("userId"), userId));
            }
            if (StringUtils.hasText(action)) {
                predicates.add(cb.equal(cb.upper(root.get("action")), action.trim().toUpperCase(Locale.ROOT)));
            }
            if (StringUtils.hasText(resourceType)) {
                predicates.add(cb.equal(cb.upper(root.get("resourceType")), resourceType.trim().toUpperCase(Locale.ROOT)));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("action")), pattern),
                        cb.like(cb.lower(root.get("resourceType")), pattern),
                        cb.like(cb.lower(root.get("resourceId")), pattern),
                        cb.like(cb.lower(root.get("ipAddress")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<AuditLog> result = auditLogRepository.findAll(spec, pageable);
        Map<UUID, String> usernames = resolveUsernames(result.getContent());
        List<AuditLogResponse> items = result.getContent().stream()
                .map(entry -> toResponse(entry, usernames.get(entry.getUserId())))
                .toList();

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
    public List<AuditLogResponse> listRecentForResource(UUID investigationId, String resourceId) {
        List<AuditLog> logs = auditLogRepository
                .findTop20ByInvestigationIdAndResourceIdOrderByCreatedAtDesc(investigationId, resourceId);
        Map<UUID, String> usernames = resolveUsernames(logs);
        return logs.stream()
                .map(entry -> toResponse(entry, usernames.get(entry.getUserId())))
                .toList();
    }

    private Map<UUID, String> resolveUsernames(List<AuditLog> logs) {
        Set<UUID> userIds = logs.stream()
                .map(AuditLog::getUserId)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        if (userIds.isEmpty()) {
            return Map.of();
        }
        return userRepository.findAllById(userIds).stream()
                .collect(Collectors.toMap(User::getId, User::getUsername, (a, b) -> a));
    }

    private AuditLogResponse toResponse(AuditLog entry, String username) {
        return new AuditLogResponse(
                entry.getId(),
                entry.getUserId(),
                username,
                entry.getInvestigationId(),
                entry.getAction(),
                entry.getResourceType(),
                entry.getResourceId(),
                entry.getIpAddress(),
                entry.getUserAgent(),
                entry.getDetails(),
                entry.getCreatedAt()
        );
    }
}
