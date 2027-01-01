package com.tracenet.service.intelligence;

import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse;
import com.tracenet.api.intelligence.dto.DashboardIntelligenceResponse.*;
import com.tracenet.api.intelligence.dto.GlobalSearchResponse;
import com.tracenet.api.intelligence.dto.GlobalSearchResponse.SearchHit;
import com.tracenet.api.intelligence.dto.InvestigationOverviewResponse;
import com.tracenet.api.investigation.dto.DashboardSummaryResponse;
import com.tracenet.api.investigation.dto.InvestigationResponse;
import com.tracenet.api.report.dto.ReportResponse;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationMember;
import com.tracenet.domain.investigation.InvestigationMemberRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.report.ForensicReport;
import com.tracenet.domain.report.ForensicReportRepository;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import com.tracenet.service.threat.RiskAssessmentEngine;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class WorkspaceIntelligenceService {

    private static final int MAX_CASE_CARDS = 12;
    private static final int MAX_RECENT_SUMMARY_CASES = 5;
    private static final int MAX_SEARCH_QUERY_LEN = 120;
    private static final int MIN_SEARCH_QUERY_LEN = 2;

    private final InvestigationRepository investigationRepository;
    private final InvestigationMemberRepository memberRepository;
    private final UserRepository userRepository;
    private final EvidenceRepository evidenceRepository;
    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final EntityRelationshipRepository relationshipRepository;
    private final AlertRepository alertRepository;
    private final ForensicReportRepository reportRepository;
    private final AuditLogRepository auditLogRepository;
    private final RiskAssessmentEngine riskEngine;

    public WorkspaceIntelligenceService(
            InvestigationRepository investigationRepository,
            InvestigationMemberRepository memberRepository,
            UserRepository userRepository,
            EvidenceRepository evidenceRepository,
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            EntityRelationshipRepository relationshipRepository,
            AlertRepository alertRepository,
            ForensicReportRepository reportRepository,
            AuditLogRepository auditLogRepository,
            RiskAssessmentEngine riskEngine
    ) {
        this.investigationRepository = investigationRepository;
        this.memberRepository = memberRepository;
        this.userRepository = userRepository;
        this.evidenceRepository = evidenceRepository;
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.relationshipRepository = relationshipRepository;
        this.alertRepository = alertRepository;
        this.reportRepository = reportRepository;
        this.auditLogRepository = auditLogRepository;
        this.riskEngine = riskEngine;
    }

    @Transactional(readOnly = true)
    public DashboardSummaryResponse getDashboardSummary(UserPrincipal principal) {
        List<Investigation> accessible = investigationRepository.findAll(
                buildAccessSpec(principal),
                Sort.by(Sort.Direction.DESC, "updatedAt")
        );

        long open = 0, active = 0, pending = 0, closed = 0;
        for (Investigation inv : accessible) {
            switch (inv.getStatus()) {
                case OPEN -> open++;
                case ACTIVE -> active++;
                case PENDING_REVIEW -> pending++;
                case CLOSED -> closed++;
                case ARCHIVED -> { /* counted in total only */ }
            }
        }

        List<UUID> ids = accessible.stream().map(Investigation::getId).toList();
        long totalEvidence = ids.isEmpty() ? 0L : evidenceRepository.countByInvestigationIdIn(ids);
        long totalEvents = ids.isEmpty() ? 0L : eventRepository.countByInvestigationIdIn(ids);
        long criticalAlerts = ids.isEmpty()
                ? 0L
                : alertRepository.countActiveByInvestigationIdInAndSeverity(
                        ids, AlertSeverity.CRITICAL, AlertStatus.DISMISSED
                );

        List<Investigation> recent = accessible.stream().limit(MAX_RECENT_SUMMARY_CASES).toList();
        return new DashboardSummaryResponse(
                accessible.size(),
                open,
                active,
                pending,
                closed,
                totalEvidence,
                criticalAlerts,
                totalEvents,
                mapToInvestigationResponses(recent)
        );
    }

    @Transactional(readOnly = true)
    public DashboardIntelligenceResponse getDashboardIntelligence(UserPrincipal principal) {
        List<Investigation> accessible = investigationRepository.findAll(
                buildAccessSpec(principal),
                Sort.by(Sort.Direction.DESC, "updatedAt")
        );

        long open = 0, active = 0, pending = 0, closed = 0;
        Map<UUID, Investigation> invById = new LinkedHashMap<>();
        for (Investigation inv : accessible) {
            invById.put(inv.getId(), inv);
            switch (inv.getStatus()) {
                case OPEN -> open++;
                case ACTIVE -> active++;
                case PENDING_REVIEW -> pending++;
                case CLOSED -> closed++;
                case ARCHIVED -> { /* counted in total only */ }
            }
        }

        if (accessible.isEmpty()) {
            return new DashboardIntelligenceResponse(
                    0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0,
                    Map.of(), List.of(), List.of(), List.of(), List.of()
            );
        }

        List<UUID> allIds = accessible.stream().map(Investigation::getId).toList();

        // Global aggregated metrics in bulk SQL queries (zero N+1)
        Map<String, Long> evidenceStatusMap = new LinkedHashMap<>();
        long failedEvidenceTotal = 0;
        long processingEvidenceTotal = 0;
        long totalEvidence = 0;
        for (Object[] row : evidenceRepository.countGroupedByStatus(allIds)) {
            EvidenceStatus status = (EvidenceStatus) row[0];
            long count = ((Number) row[1]).longValue();
            evidenceStatusMap.put(status.name(), count);
            totalEvidence += count;
            if (status == EvidenceStatus.FAILED || status == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD) {
                failedEvidenceTotal += count;
            } else if (status == EvidenceStatus.PROCESSING || status == EvidenceStatus.UPLOADED) {
                processingEvidenceTotal += count;
            }
        }

        long totalEvents = eventRepository.countByInvestigationIdIn(allIds);
        long totalEntities = entityRepository.countByInvestigationIdIn(allIds);
        long totalRelationships = relationshipRepository.countByInvestigationIdIn(allIds);
        long totalReports = reportRepository.countByInvestigationIdIn(allIds);
        long criticalAlerts = alertRepository.countActiveByInvestigationIdInAndSeverity(
                allIds, AlertSeverity.CRITICAL, AlertStatus.DISMISSED
        );
        long highAlerts = alertRepository.countActiveByInvestigationIdInAndSeverity(
                allIds, AlertSeverity.HIGH, AlertStatus.DISMISSED
        );

        // Per-case bulk breakdowns across accessible cases (capped cards for UI, attention count across all)
        Map<UUID, Long> evCountByCase = new HashMap<>();
        Map<UUID, Long> failedByCase = new HashMap<>();
        Map<UUID, Long> processingByCase = new HashMap<>();
        for (Object[] row : evidenceRepository.countGroupedByInvestigationAndStatus(allIds)) {
            UUID cid = (UUID) row[0];
            EvidenceStatus status = (EvidenceStatus) row[1];
            long count = ((Number) row[2]).longValue();
            evCountByCase.merge(cid, count, Long::sum);
            if (status == EvidenceStatus.FAILED || status == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD) {
                failedByCase.merge(cid, count, Long::sum);
            } else if (status == EvidenceStatus.PROCESSING || status == EvidenceStatus.UPLOADED) {
                processingByCase.merge(cid, count, Long::sum);
            }
        }

        Map<UUID, Long> eventsByCase = toCountMap(eventRepository.countGroupedByInvestigation(allIds));
        Map<UUID, Long> entitiesByCase = toCountMap(entityRepository.countGroupedByInvestigation(allIds));
        Map<UUID, Long> reportsByCase = toCountMap(reportRepository.countGroupedByInvestigation(allIds));

        Map<UUID, List<Alert>> alertsByCase = alertRepository.findByInvestigationIdIn(allIds).stream()
                .collect(Collectors.groupingBy(Alert::getInvestigationId));

        // Resolve lead names and member counts in bulk
        List<Investigation> cardInvs = accessible.stream().limit(MAX_CASE_CARDS).toList();
        Set<UUID> leadIds = cardInvs.stream().map(Investigation::getLeadInvestigatorId).collect(Collectors.toSet());
        Map<UUID, String> userNamesById = new HashMap<>();
        if (!leadIds.isEmpty()) {
            userRepository.findAllById(leadIds).forEach(u -> userNamesById.put(u.getId(), u.getFullName()));
        }

        long attentionCount = 0;
        for (Investigation inv : accessible) {
            UUID cid = inv.getId();
            List<Alert> caseAlerts = alertsByCase.getOrDefault(cid, List.of());
            boolean hasHighOrCritOpen = caseAlerts.stream()
                    .anyMatch(a -> a.getStatus() == AlertStatus.OPEN
                            && (a.getSeverity() == AlertSeverity.CRITICAL || a.getSeverity() == AlertSeverity.HIGH));
            boolean hasFailed = failedByCase.getOrDefault(cid, 0L) > 0;
            if (hasHighOrCritOpen || hasFailed || inv.getStatus() == InvestigationStatus.PENDING_REVIEW) {
                attentionCount++;
            }
        }

        List<CaseIntelligenceCard> cards = new ArrayList<>(cardInvs.size());
        for (Investigation inv : cardInvs) {
            UUID cid = inv.getId();
            List<Alert> caseAlerts = alertsByCase.getOrDefault(cid, List.of());
            long openAlertsCase = caseAlerts.stream().filter(a -> a.getStatus() == AlertStatus.OPEN).count();
            long critAlertsCase = caseAlerts.stream()
                    .filter(a -> a.getStatus() != AlertStatus.DISMISSED && a.getSeverity() == AlertSeverity.CRITICAL)
                    .count();
            boolean hasHighOrCritOpen = caseAlerts.stream()
                    .anyMatch(a -> a.getStatus() == AlertStatus.OPEN
                            && (a.getSeverity() == AlertSeverity.CRITICAL || a.getSeverity() == AlertSeverity.HIGH));
            RiskAssessmentEngine.IncidentRiskSummary risk = riskEngine.calculateIncidentScopedRisk(caseAlerts);
            boolean hasAssessment = !caseAlerts.isEmpty();
            long failedCase = failedByCase.getOrDefault(cid, 0L);
            boolean needsAttention = hasHighOrCritOpen || failedCase > 0
                    || inv.getStatus() == InvestigationStatus.PENDING_REVIEW;
            int memberCount = (int) memberRepository.countByInvestigationId(cid);

            cards.add(new CaseIntelligenceCard(
                    cid,
                    inv.getReferenceCode(),
                    inv.getTitle(),
                    inv.getStatus(),
                    inv.getPriority(),
                    userNamesById.getOrDefault(inv.getLeadInvestigatorId(), "Unknown"),
                    memberCount,
                    evCountByCase.getOrDefault(cid, 0L),
                    failedCase,
                    processingByCase.getOrDefault(cid, 0L),
                    eventsByCase.getOrDefault(cid, 0L),
                    entitiesByCase.getOrDefault(cid, 0L),
                    openAlertsCase,
                    critAlertsCase,
                    reportsByCase.getOrDefault(cid, 0L),
                    risk.riskScore(),
                    riskEngine.scoreToSeverity(risk.riskScore()),
                    hasAssessment,
                    needsAttention,
                    inv.getUpdatedAt()
            ));
        }

        // Priority alerts (CRITICAL / HIGH, non-dismissed)
        List<PriorityAlertItem> priorityAlerts = alertRepository.findPriorityAlerts(
                        allIds,
                        List.of(AlertSeverity.CRITICAL, AlertSeverity.HIGH),
                        AlertStatus.DISMISSED,
                        PageRequest.of(0, 8)
                ).stream()
                .map(a -> toPriorityAlert(a, invById.get(a.getInvestigationId())))
                .toList();

        // Top discovered entities across accessible investigations
        List<EntityDiscoveryItem> topEntities = entityRepository
                .findTop8ByInvestigationIdInOrderByRiskScoreDescOccurrenceCountDesc(allIds)
                .stream()
                .map(e -> toEntityItem(e, invById.get(e.getInvestigationId())))
                .toList();

        // Recent audit activity scoped to accessible investigations
        List<AuditLog> logs = auditLogRepository.findTop10ByInvestigationIdInOrderByCreatedAtDesc(allIds);
        List<ActivityFeedItem> recentActivity = mapActivityLogs(logs, invById, userNamesById);

        return new DashboardIntelligenceResponse(
                accessible.size(),
                open,
                active,
                pending,
                closed,
                attentionCount,
                totalEvidence,
                failedEvidenceTotal,
                processingEvidenceTotal,
                totalEvents,
                totalEntities,
                totalRelationships,
                totalReports,
                criticalAlerts,
                highAlerts,
                evidenceStatusMap,
                cards,
                priorityAlerts,
                topEntities,
                recentActivity
        );
    }

    @Transactional(readOnly = true)
    public InvestigationOverviewResponse getInvestigationOverview(UUID investigationId) {
        Investigation inv = investigationRepository.findById(investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Investigation not found: " + investigationId));

        Map<String, Long> evidenceStatusMap = new LinkedHashMap<>();
        long evidenceCount = 0;
        long failedCount = 0;
        long processingCount = 0;
        for (Object[] row : evidenceRepository.countGroupedByStatusForInvestigation(investigationId)) {
            EvidenceStatus status = (EvidenceStatus) row[0];
            long count = ((Number) row[1]).longValue();
            evidenceStatusMap.put(status.name(), count);
            evidenceCount += count;
            if (status == EvidenceStatus.FAILED || status == EvidenceStatus.CORRUPTED_MISSING_PAYLOAD) {
                failedCount += count;
            } else if (status == EvidenceStatus.PROCESSING || status == EvidenceStatus.UPLOADED) {
                processingCount += count;
            }
        }

        List<Alert> alerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId);
        RiskAssessmentEngine.IncidentRiskSummary risk = riskEngine.calculateIncidentScopedRisk(alerts);
        long openAlerts = alerts.stream().filter(a -> a.getStatus() == AlertStatus.OPEN).count();
        long criticalAlerts = alerts.stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED && a.getSeverity() == AlertSeverity.CRITICAL)
                .count();
        long highAlerts = alerts.stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED && a.getSeverity() == AlertSeverity.HIGH)
                .count();

        List<PriorityAlertItem> topAlerts = alerts.stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED)
                .limit(5)
                .map(a -> toPriorityAlert(a, inv))
                .toList();

        List<EntityDiscoveryItem> topEntities = entityRepository
                .findTop6ByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId)
                .stream()
                .map(e -> toEntityItem(e, inv))
                .toList();

        List<AuditLog> logs = auditLogRepository.findTop8ByInvestigationIdOrderByCreatedAtDesc(investigationId);
        List<ActivityFeedItem> activity = mapActivityLogs(logs, Map.of(investigationId, inv), new HashMap<>());

        List<ReportResponse> recentReports = reportRepository
                .findTop4ByInvestigationIdOrderByGeneratedAtDesc(investigationId)
                .stream()
                .map(this::toReportResponse)
                .toList();

        return new InvestigationOverviewResponse(
                investigationId,
                risk.riskScore(),
                riskEngine.scoreToSeverity(risk.riskScore()),
                risk.pivotBonusCount(),
                !alerts.isEmpty(),
                alerts.size(),
                openAlerts,
                criticalAlerts,
                highAlerts,
                evidenceCount,
                failedCount,
                processingCount,
                evidenceStatusMap,
                eventRepository.countByInvestigationId(investigationId),
                entityRepository.countByInvestigationId(investigationId),
                relationshipRepository.countByInvestigationId(investigationId),
                reportRepository.countByInvestigationId(investigationId),
                topAlerts,
                topEntities,
                activity,
                recentReports
        );
    }

    @Transactional(readOnly = true)
    public GlobalSearchResponse globalSearch(UserPrincipal principal, String rawQuery, int limit) {
        String trimmed = rawQuery == null ? "" : rawQuery.trim();
        if (trimmed.length() > MAX_SEARCH_QUERY_LEN) {
            throw new IllegalArgumentException("Search query must be at most " + MAX_SEARCH_QUERY_LEN + " characters");
        }
        if (trimmed.length() < MIN_SEARCH_QUERY_LEN) {
            return new GlobalSearchResponse(trimmed, 0, List.of(), List.of(), List.of(), List.of());
        }

        int safeLimit = Math.min(Math.max(limit, 1), 20);
        String pattern = "%" + trimmed.toLowerCase(Locale.ROOT) + "%";

        List<Investigation> accessible = investigationRepository.findAll(
                buildAccessSpec(principal),
                Sort.by(Sort.Direction.DESC, "updatedAt")
        );
        if (accessible.isEmpty()) {
            return new GlobalSearchResponse(trimmed, 0, List.of(), List.of(), List.of(), List.of());
        }

        Map<UUID, Investigation> invById = accessible.stream()
                .collect(Collectors.toMap(Investigation::getId, Function.identity()));
        List<UUID> accessibleIds = new ArrayList<>(invById.keySet());

        // 1. Matching investigations
        List<SearchHit> invHits = accessible.stream()
                .filter(i -> containsIgnoreCase(i.getReferenceCode(), trimmed)
                        || containsIgnoreCase(i.getTitle(), trimmed)
                        || containsIgnoreCase(i.getDescription(), trimmed))
                .limit(safeLimit)
                .map(i -> new SearchHit(
                        "INVESTIGATION", i.getId(), i.getId(), i.getReferenceCode(), i.getTitle(),
                        "overview", i.getTitle(), i.getReferenceCode() + " · " + i.getStatus(),
                        i.getPriority().name()
                ))
                .toList();

        // 2. Matching evidence records
        Specification<Evidence> evSpec = (root, query, cb) -> cb.and(
                root.get("investigationId").in(accessibleIds),
                cb.or(
                        cb.like(cb.lower(root.get("fileName")), pattern),
                        cb.like(cb.lower(root.get("sha256Hash")), pattern),
                        cb.like(cb.lower(root.get("sourceAttribution")), pattern)
                )
        );
        List<SearchHit> evHits = evidenceRepository
                .findAll(evSpec, PageRequest.of(0, safeLimit, Sort.by(Sort.Direction.DESC, "uploadedAt")))
                .getContent().stream()
                .map(ev -> {
                    Investigation inv = invById.get(ev.getInvestigationId());
                    return new SearchHit(
                            "EVIDENCE", ev.getId(), ev.getInvestigationId(),
                            inv != null ? inv.getReferenceCode() : "",
                            inv != null ? inv.getTitle() : "",
                            "evidence", ev.getFileName(),
                            ev.getFileType() + " · " + ev.getSha256Hash().substring(0, Math.min(12, ev.getSha256Hash().length())) + "…",
                            ev.getStatus().name()
                    );
                })
                .toList();

        // 3. Matching forensic entities
        Specification<ForensicEntity> entSpec = (root, query, cb) -> cb.and(
                root.get("investigationId").in(accessibleIds),
                cb.or(
                        cb.like(cb.lower(root.get("normalizedValue")), pattern),
                        cb.like(cb.lower(root.get("displayName")), pattern)
                )
        );
        List<SearchHit> entHits = entityRepository
                .findAll(entSpec, PageRequest.of(0, safeLimit, Sort.by(Sort.Direction.DESC, "riskScore")))
                .getContent().stream()
                .map(ent -> {
                    Investigation inv = invById.get(ent.getInvestigationId());
                    return new SearchHit(
                            "ENTITY", ent.getId(), ent.getInvestigationId(),
                            inv != null ? inv.getReferenceCode() : "",
                            inv != null ? inv.getTitle() : "",
                            "entities", ent.getDisplayName(),
                            ent.getEntityType() + " · " + ent.getOccurrenceCount() + " events",
                            "RISK " + ent.getRiskScore()
                    );
                })
                .toList();

        // 4. Matching threat alerts
        Specification<Alert> alertSpec = (root, query, cb) -> cb.and(
                root.get("investigationId").in(accessibleIds),
                cb.or(
                        cb.like(cb.lower(root.get("title")), pattern),
                        cb.like(cb.lower(root.get("description")), pattern),
                        cb.like(cb.lower(root.get("ruleCode")), pattern),
                        cb.like(cb.lower(root.get("mitreTechniqueId")), pattern)
                )
        );
        List<SearchHit> alertHits = alertRepository
                .findAll(alertSpec, PageRequest.of(0, safeLimit, Sort.by(Sort.Direction.DESC, "riskScore")))
                .getContent().stream()
                .map(a -> {
                    Investigation inv = invById.get(a.getInvestigationId());
                    return new SearchHit(
                            "ALERT", a.getId(), a.getInvestigationId(),
                            inv != null ? inv.getReferenceCode() : "",
                            inv != null ? inv.getTitle() : "",
                            "threats", a.getTitle(),
                            a.getRuleCode() + (a.getMitreTechniqueId() != null ? " · " + a.getMitreTechniqueId() : ""),
                            a.getSeverity().name()
                    );
                })
                .toList();

        int total = invHits.size() + evHits.size() + entHits.size() + alertHits.size();
        return new GlobalSearchResponse(trimmed, total, invHits, evHits, entHits, alertHits);
    }

    private Specification<Investigation> buildAccessSpec(UserPrincipal principal) {
        if (principal.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals(Role.ROLE_ADMIN.name()))) {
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
            Predicate isLead = cb.equal(root.get("leadInvestigatorId"), principal.getId());
            return cb.or(isLead, cb.exists(memberSubquery));
        };
    }

    private List<InvestigationResponse> mapToInvestigationResponses(List<Investigation> investigations) {
        if (investigations.isEmpty()) {
            return List.of();
        }
        Set<UUID> leadIds = investigations.stream().map(Investigation::getLeadInvestigatorId).collect(Collectors.toSet());
        Map<UUID, User> usersById = userRepository.findAllById(leadIds).stream()
                .collect(Collectors.toMap(User::getId, Function.identity()));
        return investigations.stream()
                .map(inv -> {
                    User lead = usersById.get(inv.getLeadInvestigatorId());
                    int count = (int) memberRepository.countByInvestigationId(inv.getId());
                    return new InvestigationResponse(
                            inv.getId(), inv.getReferenceCode(), inv.getTitle(), inv.getDescription(),
                            inv.getStatus(), inv.getPriority(), inv.getLeadInvestigatorId(),
                            lead != null ? lead.getFullName() : "Unknown",
                            inv.getIncidentDate(), count, null, inv.getCreatedAt(), inv.getUpdatedAt()
                    );
                })
                .toList();
    }

    private List<ActivityFeedItem> mapActivityLogs(
            List<AuditLog> logs,
            Map<UUID, Investigation> invById,
            Map<UUID, String> userNamesById
    ) {
        if (logs.isEmpty()) {
            return List.of();
        }
        Set<UUID> missingUserIds = logs.stream()
                .map(AuditLog::getUserId)
                .filter(id -> id != null && !userNamesById.containsKey(id))
                .collect(Collectors.toSet());
        if (!missingUserIds.isEmpty()) {
            userRepository.findAllById(missingUserIds).forEach(u -> userNamesById.put(u.getId(), u.getFullName()));
        }
        return logs.stream()
                .map(l -> {
                    Investigation inv = l.getInvestigationId() != null ? invById.get(l.getInvestigationId()) : null;
                    String actor = l.getUserId() != null ? userNamesById.getOrDefault(l.getUserId(), "System") : "System";
                    return new ActivityFeedItem(
                            l.getId(),
                            l.getInvestigationId(),
                            inv != null ? inv.getReferenceCode() : null,
                            l.getAction(),
                            l.getResourceType(),
                            l.getResourceId(),
                            actor,
                            l.getCreatedAt()
                    );
                })
                .toList();
    }

    private PriorityAlertItem toPriorityAlert(Alert a, Investigation inv) {
        return new PriorityAlertItem(
                a.getId(),
                a.getInvestigationId(),
                inv != null ? inv.getReferenceCode() : "",
                a.getTitle(),
                a.getRuleCode(),
                a.getSeverity(),
                a.getStatus(),
                a.getRiskScore(),
                a.getMitreTechniqueId(),
                a.getCreatedAt()
        );
    }

    private EntityDiscoveryItem toEntityItem(ForensicEntity e, Investigation inv) {
        return new EntityDiscoveryItem(
                e.getId(),
                e.getInvestigationId(),
                inv != null ? inv.getReferenceCode() : "",
                e.getEntityType(),
                e.getNormalizedValue(),
                e.getDisplayName(),
                e.getRiskScore(),
                e.getOccurrenceCount()
        );
    }

    private ReportResponse toReportResponse(ForensicReport r) {
        return new ReportResponse(
                r.getId(), r.getInvestigationId(), r.getTitle(), r.getReportType(),
                r.getSha256Hash(), r.getFileSizeBytes(), r.getGeneratedById(), r.getGeneratedAt()
        );
    }

    private Map<UUID, Long> toCountMap(List<Object[]> rows) {
        Map<UUID, Long> map = new HashMap<>();
        for (Object[] row : rows) {
            map.put((UUID) row[0], ((Number) row[1]).longValue());
        }
        return map;
    }

    private boolean containsIgnoreCase(String field, String needle) {
        return field != null && field.toLowerCase(Locale.ROOT).contains(needle.toLowerCase(Locale.ROOT));
    }
}
