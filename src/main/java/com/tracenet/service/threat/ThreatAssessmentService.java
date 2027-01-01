package com.tracenet.service.threat;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.PagedResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.threat.dto.*;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class ThreatAssessmentService {

    private final InvestigationRepository investigationRepository;
    private final AlertRepository alertRepository;
    private final ForensicEntityRepository entityRepository;
    private final ForensicEventRepository eventRepository;
    private final RiskAssessmentEngine riskEngine;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public ThreatAssessmentService(
            InvestigationRepository investigationRepository,
            AlertRepository alertRepository,
            ForensicEntityRepository entityRepository,
            ForensicEventRepository eventRepository,
            RiskAssessmentEngine riskEngine,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.investigationRepository = investigationRepository;
        this.alertRepository = alertRepository;
        this.entityRepository = entityRepository;
        this.eventRepository = eventRepository;
        this.riskEngine = riskEngine;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public ThreatAssessmentSummaryResponse assessInvestigation(
            UUID investigationId,
            UUID actorUserId,
            String ipAddress,
            String userAgent
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }

        RiskAssessmentEngine.AssessmentResult result = riskEngine.assess(investigationId);

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("riskScore", result.investigationRiskScore());
        auditDetails.put("overallSeverity", result.overallSeverity().name());
        auditDetails.put("alertsGeneratedOrUpdated", result.alertsGeneratedOrUpdated());
        auditDetails.put("entitiesScored", result.entitiesScored());
        auditDetails.put("causalPivotBonusCount", result.causalPivotBonusCount());
        writeAuditLog(
                actorUserId,
                investigationId,
                "THREAT_ASSESSMENT_COMPLETED",
                "INVESTIGATION",
                investigationId.toString(),
                ipAddress,
                userAgent,
                auditDetails
        );

        return buildSummary(
                investigationId,
                result.investigationRiskScore(),
                result.overallSeverity(),
                result.alertsGeneratedOrUpdated(),
                result.entitiesScored(),
                result.causalPivotBonusCount()
        );
    }

    @Transactional(readOnly = true)
    public ThreatAssessmentSummaryResponse getSummary(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        List<Alert> activeAlerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId)
                .stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED)
                .toList();

        // Aggregate strictly per incident scope (primaryEntityId) matching RiskAssessmentEngine.assess()
        Map<UUID, Double> incidentContributions = new LinkedHashMap<>();
        Map<UUID, Double> incidentPivotBonuses = new LinkedHashMap<>();
        for (Alert alert : activeAlerts) {
            UUID scopeId = alert.getPrimaryEntityId() != null ? alert.getPrimaryEntityId() : alert.getId();
            double contribution = alert.getRiskScore();
            double pivotBonus = 0.0;
            String breakdownJson = alert.getScoreBreakdown();
            if (StringUtils.hasText(breakdownJson)) {
                try {
                    var node = objectMapper.readTree(breakdownJson);
                    if (node.has("dampedContribution") && node.get("dampedContribution").isNumber()) {
                        contribution = node.get("dampedContribution").asDouble();
                    }
                    if (node.has("causalPivotBonus") && node.get("causalPivotBonus").isNumber()) {
                        pivotBonus = node.get("causalPivotBonus").asDouble();
                    }
                } catch (JsonProcessingException ignored) {
                    // Fallback to alert.riskScore when legacy/manual breakdown JSON is absent
                }
            }
            incidentContributions.merge(scopeId, contribution, Double::sum);
            incidentPivotBonuses.merge(scopeId, pivotBonus, Math::max);
        }

        List<Double> incidentScores = new ArrayList<>();
        int pivotBonusCount = 0;
        for (Map.Entry<UUID, Double> entry : incidentContributions.entrySet()) {
            double bonus = incidentPivotBonuses.getOrDefault(entry.getKey(), 0.0);
            if (bonus > 0.0) {
                pivotBonusCount++;
            }
            incidentScores.add(Math.min(RiskAssessmentEngine.MAX_SCORE, entry.getValue() + bonus));
        }

        int riskScore = riskEngine.aggregateCaseRisk(incidentScores);
        AlertSeverity severity = riskEngine.scoreToSeverity(riskScore);

        return buildSummary(investigationId, riskScore, severity, 0, 0, pivotBonusCount);
    }

    @Transactional(readOnly = true)
    public MitreSummaryResponse getMitreSummary(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        List<Alert> alerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(investigationId)
                .stream()
                .filter(a -> a.getStatus() != AlertStatus.DISMISSED && a.getMitreTechniqueId() != null)
                .toList();

        Map<String, List<Alert>> byTactic = new LinkedHashMap<>();
        for (Alert alert : alerts) {
            String tactic = alert.getMitreTactic() != null ? alert.getMitreTactic() : "Unknown";
            byTactic.computeIfAbsent(tactic, k -> new ArrayList<>()).add(alert);
        }

        Set<String> uniqueTechniques = new HashSet<>();
        List<MitreSummaryResponse.MitreTacticGroup> tacticGroups = new ArrayList<>();

        for (Map.Entry<String, List<Alert>> entry : byTactic.entrySet()) {
            Map<String, List<Alert>> byTech = new LinkedHashMap<>();
            for (Alert alert : entry.getValue()) {
                byTech.computeIfAbsent(alert.getMitreTechniqueId(), k -> new ArrayList<>()).add(alert);
                uniqueTechniques.add(alert.getMitreTechniqueId());
            }

            List<MitreSummaryResponse.MitreTechniqueHit> hits = new ArrayList<>();
            for (Map.Entry<String, List<Alert>> techEntry : byTech.entrySet()) {
                List<Alert> techAlerts = techEntry.getValue();
                AlertSeverity maxSev = techAlerts.stream()
                        .map(Alert::getSeverity)
                        .max(Comparator.comparingInt(Enum::ordinal))
                        .orElse(AlertSeverity.LOW);
                int maxScore = techAlerts.stream().mapToInt(Alert::getRiskScore).max().orElse(0);
                hits.add(new MitreSummaryResponse.MitreTechniqueHit(
                        techEntry.getKey(),
                        techAlerts.get(0).getMitreTechniqueName(),
                        techAlerts.size(),
                        maxSev,
                        maxScore
                ));
            }

            tacticGroups.add(new MitreSummaryResponse.MitreTacticGroup(
                    entry.getKey(),
                    entry.getValue().size(),
                    hits
            ));
        }

        return new MitreSummaryResponse(investigationId, uniqueTechniques.size(), tacticGroups);
    }

    @Transactional(readOnly = true)
    public PagedResponse<AlertResponse> listAlerts(
            UUID investigationId,
            AlertStatus status,
            AlertSeverity severity,
            String ruleCode,
            String mitreTechniqueId,
            int page,
            int size
    ) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(
                safePage, safeSize,
                Sort.by(Sort.Direction.DESC, "riskScore", "createdAt")
        );

        Specification<Alert> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (status != null) {
                predicates.add(cb.equal(root.get("status"), status));
            }
            if (severity != null) {
                predicates.add(cb.equal(root.get("severity"), severity));
            }
            if (StringUtils.hasText(ruleCode)) {
                predicates.add(cb.equal(cb.upper(root.get("ruleCode")), ruleCode.trim().toUpperCase(Locale.ROOT)));
            }
            if (StringUtils.hasText(mitreTechniqueId)) {
                predicates.add(cb.equal(
                        cb.upper(root.get("mitreTechniqueId")),
                        mitreTechniqueId.trim().toUpperCase(Locale.ROOT)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<Alert> result = alertRepository.findAll(spec, pageable);
        List<AlertResponse> items = mapWithEntityLabels(result.getContent());

        return new PagedResponse<>(
                items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(),
                result.isFirst(), result.isLast()
        );
    }

    @Transactional(readOnly = true)
    public AlertResponse getAlert(UUID investigationId, UUID alertId) {
        Alert alert = alertRepository.findByIdAndInvestigationId(alertId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found: " + alertId));
        return mapWithEntityLabels(List.of(alert)).get(0);
    }

    @Transactional(readOnly = true)
    public List<ForensicEventResponse> getAlertEvidence(UUID investigationId, UUID alertId) {
        Alert alert = alertRepository.findByIdAndInvestigationId(alertId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found: " + alertId));

        String rawIds = alert.getSupportingEventIds();
        if (!StringUtils.hasText(rawIds)) {
            return List.of();
        }

        Set<UUID> eventIds = new LinkedHashSet<>();
        try {
            JsonNode arrayNode = objectMapper.readTree(rawIds);
            if (arrayNode != null && arrayNode.isArray()) {
                for (JsonNode item : arrayNode) {
                    if (item.isTextual()) {
                        try {
                            eventIds.add(UUID.fromString(item.asText()));
                        } catch (IllegalArgumentException ignored) {
                            // Ignore malformed UUID entries safely
                        }
                    }
                }
            }
        } catch (JsonProcessingException ignored) {
            return List.of();
        }

        if (eventIds.isEmpty()) {
            return List.of();
        }

        return eventRepository.findAllById(eventIds).stream()
                .filter(ev -> investigationId.equals(ev.getInvestigationId()))
                .sorted(Comparator.comparing(ForensicEvent::getTimestampUtc, Comparator.nullsLast(Comparator.naturalOrder()))
                        .thenComparingLong(ForensicEvent::getRawRecordNumber)
                        .thenComparing(ForensicEvent::getId, Comparator.nullsLast(Comparator.naturalOrder())))
                .map(ev -> new ForensicEventResponse(
                        ev.getId(),
                        ev.getEvidenceId(),
                        ev.getTimestampUtc(),
                        ev.getEventType(),
                        ev.getCategory(),
                        ev.getSeverity(),
                        ev.getOutcome(),
                        ev.getSourceIp(),
                        ev.getDestinationIp(),
                        ev.getUsername(),
                        ev.getHostname(),
                        ev.getDomain(),
                        ev.getAction(),
                        ev.getParserName(),
                        ev.getRawRecordNumber(),
                        ev.getEventFingerprint(),
                        ev.getRawPayload(),
                        ev.getParsedAttributes()
                ))
                .toList();
    }

    @Transactional
    public AlertResponse triageAlert(
            UUID investigationId,
            UUID alertId,
            TriageAlertRequest request,
            UUID actorUserId,
            String ipAddress,
            String userAgent
    ) {
        Alert alert = alertRepository.findByIdAndInvestigationId(alertId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Alert not found: " + alertId));

        AlertStatus previous = alert.getStatus();
        alert.setStatus(request.status());
        alert.setTriagedById(actorUserId);
        alert.setTriagedAt(Instant.now());
        if (request.triageNotes() != null) {
            alert.setTriageNotes(request.triageNotes().trim());
        }
        alert = alertRepository.save(alert);

        Map<String, Object> auditDetails = new LinkedHashMap<>();
        auditDetails.put("previousStatus", previous.name());
        auditDetails.put("newStatus", alert.getStatus().name());
        auditDetails.put("ruleCode", alert.getRuleCode());
        if (alert.getTriageNotes() != null) {
            auditDetails.put("triageNotes", alert.getTriageNotes());
        }
        writeAuditLog(
                actorUserId,
                investigationId,
                "ALERT_TRIAGED",
                "ALERT",
                alert.getId().toString(),
                ipAddress,
                userAgent,
                auditDetails
        );

        return mapWithEntityLabels(List.of(alert)).get(0);
    }

    private ThreatAssessmentSummaryResponse buildSummary(
            UUID investigationId,
            int riskScore,
            AlertSeverity overallSeverity,
            int generatedOrUpdated,
            int entitiesScored,
            int pivotBonusCount
    ) {
        long total = alertRepository.countByInvestigationId(investigationId);
        long open = alertRepository.countByInvestigationIdAndStatus(investigationId, AlertStatus.OPEN);
        long ack = alertRepository.countByInvestigationIdAndStatus(investigationId, AlertStatus.ACKNOWLEDGED);
        long dismissed = alertRepository.countByInvestigationIdAndStatus(investigationId, AlertStatus.DISMISSED);
        long resolved = alertRepository.countByInvestigationIdAndStatus(investigationId, AlertStatus.RESOLVED);

        Map<String, Long> severityBreakdown = new LinkedHashMap<>();
        for (AlertSeverity sev : AlertSeverity.values()) {
            severityBreakdown.put(sev.name(), alertRepository.countByInvestigationIdAndSeverity(investigationId, sev));
        }

        return new ThreatAssessmentSummaryResponse(
                investigationId,
                riskScore,
                overallSeverity,
                total,
                open,
                ack,
                dismissed,
                resolved,
                generatedOrUpdated,
                entitiesScored,
                pivotBonusCount,
                severityBreakdown,
                Instant.now()
        );
    }

    private List<AlertResponse> mapWithEntityLabels(List<Alert> alerts) {
        if (alerts.isEmpty()) {
            return List.of();
        }
        Set<UUID> entityIds = alerts.stream()
                .map(Alert::getPrimaryEntityId)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());
        Map<UUID, ForensicEntity> entitiesById = entityIds.isEmpty()
                ? Map.of()
                : entityRepository.findAllById(entityIds).stream()
                        .collect(Collectors.toMap(ForensicEntity::getId, Function.identity()));

        return alerts.stream()
                .map(a -> {
                    ForensicEntity primary = a.getPrimaryEntityId() != null ? entitiesById.get(a.getPrimaryEntityId()) : null;
                    return new AlertResponse(
                            a.getId(),
                            a.getInvestigationId(),
                            a.getTitle(),
                            a.getDescription(),
                            a.getRuleCode(),
                            a.getSeverity(),
                            a.getStatus(),
                            a.getRiskScore(),
                            a.getConfidenceScore(),
                            a.getMitreTactic(),
                            a.getMitreTechniqueId(),
                            a.getMitreTechniqueName(),
                            a.getPrimaryEntityId(),
                            primary != null ? primary.getDisplayName() : null,
                            a.getSupportingEventIds(),
                            a.getScoreBreakdown(),
                            a.getTriagedById(),
                            a.getTriagedAt(),
                            a.getTriageNotes(),
                            a.getCreatedAt(),
                            a.getUpdatedAt()
                    );
                })
                .toList();
    }

    private void writeAuditLog(
            UUID userId,
            UUID investigationId,
            String action,
            String resourceType,
            String resourceId,
            String ipAddress,
            String userAgent,
            Map<String, Object> details
    ) {
        String json;
        try {
            json = objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
        auditLogRepository.save(new AuditLog(
                userId, investigationId, action, resourceType, resourceId, ipAddress, userAgent, json
        ));
    }
}
