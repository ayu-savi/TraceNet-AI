package com.tracenet.service.threat;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.alert.AlertSeverity;
import com.tracenet.domain.alert.AlertStatus;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.relationship.*;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
public class RiskAssessmentEngine {

    public record RuleParameters(double baseWeight, double cap) {}

    public static final double CAUSAL_PIVOT_BONUS = 15.0;
    public static final double MAX_SCORE = 100.0;

    private static final Map<String, RuleParameters> RULE_PARAMS = Map.of(
            "R-AUTH-001", new RuleParameters(20.0, 45.0),
            "R-AUTH-002", new RuleParameters(25.0, 40.0),
            "R-PIVOT-001", new RuleParameters(28.0, 45.0),
            "R-NET-001", new RuleParameters(12.0, 30.0)
    );
    private static final RuleParameters DEFAULT_PARAMS = new RuleParameters(10.0, 25.0);

    public record AssessmentResult(
            int investigationRiskScore,
            AlertSeverity overallSeverity,
            int alertsGeneratedOrUpdated,
            int entitiesScored,
            int causalPivotBonusCount
    ) {}

    public record IncidentRiskSummary(
            int riskScore,
            int pivotBonusCount
    ) {}

    private final EntityRelationshipRepository relationshipRepository;
    private final RelationshipEvidenceRepository relationshipEvidenceRepository;
    private final EventObservationGroupRepository observationGroupRepository;
    private final ForensicEntityRepository entityRepository;
    private final AlertRepository alertRepository;
    private final MitreAttackMapper mitreMapper;
    private final ObjectMapper objectMapper;

    public RiskAssessmentEngine(
            EntityRelationshipRepository relationshipRepository,
            RelationshipEvidenceRepository relationshipEvidenceRepository,
            EventObservationGroupRepository observationGroupRepository,
            ForensicEntityRepository entityRepository,
            AlertRepository alertRepository,
            MitreAttackMapper mitreMapper,
            ObjectMapper objectMapper
    ) {
        this.relationshipRepository = relationshipRepository;
        this.relationshipEvidenceRepository = relationshipEvidenceRepository;
        this.observationGroupRepository = observationGroupRepository;
        this.entityRepository = entityRepository;
        this.alertRepository = alertRepository;
        this.mitreMapper = mitreMapper;
        this.objectMapper = objectMapper;
    }

    /**
     * Computes damped, capped rule contribution:
     * min(L_r, W_r * (1 + ln(max(1, N_distinct_observation_groups))))
     */
    public double calculateRuleContribution(String ruleCode, int distinctObservationGroups) {
        RuleParameters params = RULE_PARAMS.getOrDefault(
                ruleCode != null ? ruleCode.toUpperCase(Locale.ROOT) : "",
                DEFAULT_PARAMS
        );
        int effectiveN = Math.max(1, distinctObservationGroups);
        double damped = params.baseWeight() * (1.0 + Math.log(effectiveN));
        return Math.min(params.cap(), roundTwo(damped));
    }

    /**
     * Max-dominant damped aggregation across incident scores (s1 >= s2 >= ... >= sm):
     * min(100, s1 + 0.15 * sum_{k=2..m}(sk / k))
     */
    public int aggregateCaseRisk(List<Double> incidentScores) {
        if (incidentScores == null || incidentScores.isEmpty()) {
            return 0;
        }
        List<Double> sorted = new ArrayList<>(incidentScores);
        sorted.sort(Comparator.reverseOrder());

        double score = sorted.get(0);
        double residual = 0.0;
        for (int i = 1; i < sorted.size(); i++) {
            residual += sorted.get(i) / (i + 1);
        }
        return (int) Math.round(Math.min(MAX_SCORE, Math.max(0.0, score + 0.15 * residual)));
    }

    public AlertSeverity scoreToSeverity(int score) {
        if (score >= 75) return AlertSeverity.CRITICAL;
        if (score >= 55) return AlertSeverity.HIGH;
        if (score >= 30) return AlertSeverity.MEDIUM;
        return AlertSeverity.LOW;
    }

    /**
     * Aggregates persisted alerts strictly per incident scope (primaryEntityId),
     * excluding analyst-DISMISSED alerts. Shared single source of truth for
     * ThreatAssessmentService.getSummary() and ReportGenerationService.generateReport().
     */
    public IncidentRiskSummary calculateIncidentScopedRisk(List<Alert> alerts) {
        if (alerts == null || alerts.isEmpty()) {
            return new IncidentRiskSummary(0, 0);
        }
        Map<UUID, Double> incidentContributions = new LinkedHashMap<>();
        Map<UUID, Double> incidentPivotBonuses = new LinkedHashMap<>();
        for (Alert alert : alerts) {
            if (alert.getStatus() == AlertStatus.DISMISSED) {
                continue;
            }
            UUID scopeId = alert.getPrimaryEntityId() != null ? alert.getPrimaryEntityId() : alert.getId();
            double contribution = alert.getRiskScore();
            double pivotBonus = 0.0;
            String breakdownJson = alert.getScoreBreakdown();
            if (breakdownJson != null && !breakdownJson.isBlank()) {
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
            incidentScores.add(Math.min(MAX_SCORE, entry.getValue() + bonus));
        }
        return new IncidentRiskSummary(aggregateCaseRisk(incidentScores), pivotBonusCount);
    }

    public AssessmentResult assess(UUID investigationId) {
        List<EntityRelationship> relationships = relationshipRepository
                .findByInvestigationIdOrderByWeightDesc(investigationId);
        List<ForensicEntity> entities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        List<EventObservationGroup> groups = observationGroupRepository.findByInvestigationId(investigationId);

        Map<UUID, UUID> eventToCanonical = buildEventCanonicalMap(groups);
        Map<UUID, ForensicEntity> entityMap = new HashMap<>();
        for (ForensicEntity e : entities) {
            entityMap.put(e.getId(), e);
        }

        // Bulk load all supporting evidence links in a single query (eliminates N+1)
        Map<UUID, List<RelationshipEvidence>> linksByRelId = new HashMap<>();
        if (!relationships.isEmpty()) {
            List<UUID> relIds = relationships.stream()
                    .map(EntityRelationship::getId)
                    .filter(Objects::nonNull)
                    .toList();
            if (!relIds.isEmpty()) {
                for (RelationshipEvidence link : relationshipEvidenceRepository.findByRelationshipIdIn(relIds)) {
                    linksByRelId.computeIfAbsent(link.getRelationshipId(), k -> new ArrayList<>()).add(link);
                }
            }
        }

        // Track rules, node involvement, and scores per primary source entity (incident scope)
        Map<UUID, Set<String>> rulesBySource = new HashMap<>();
        Map<UUID, Set<UUID>> chainNodesBySource = new HashMap<>();
        Map<UUID, Double> rawIncidentScores = new HashMap<>();
        Set<UUID> activePivotSources = new HashSet<>();
        Map<UUID, Integer> entityScores = new HashMap<>();
        Map<UUID, Set<UUID>> pivotTargetsByNode = new HashMap<>();

        for (EntityRelationship rel : relationships) {
            if ("R-PIVOT-001".equalsIgnoreCase(rel.getRuleCode())) {
                pivotTargetsByNode.computeIfAbsent(rel.getSourceEntityId(), k -> new HashSet<>())
                        .add(rel.getTargetEntityId());
            }
        }

        // PASS 1: Build complete order-independent incident graph and per-relationship contributions
        record RelComputation(
                EntityRelationship rel,
                String ruleCode,
                UUID primaryEntityId,
                Set<UUID> supportingEventIds,
                int distinctCount,
                double contribution,
                RuleParameters params
        ) {}
        List<RelComputation> computations = new ArrayList<>(relationships.size());

        for (EntityRelationship rel : relationships) {
            String ruleCode = rel.getRuleCode() != null ? rel.getRuleCode().toUpperCase(Locale.ROOT) : "UNKNOWN";
            UUID primaryEntityId = rel.getSourceEntityId();

            List<RelationshipEvidence> links = linksByRelId.getOrDefault(rel.getId(), List.of());
            Set<UUID> supportingEventIds = new LinkedHashSet<>();
            Set<UUID> distinctGroups = new HashSet<>();
            for (RelationshipEvidence link : links) {
                supportingEventIds.add(link.getEventId());
                distinctGroups.add(eventToCanonical.getOrDefault(link.getEventId(), link.getEventId()));
            }
            int distinctCount = Math.max(1, distinctGroups.isEmpty() ? rel.getSupportingEventCount() : distinctGroups.size());

            double contribution = calculateRuleContribution(ruleCode, distinctCount);
            RuleParameters params = RULE_PARAMS.getOrDefault(ruleCode, DEFAULT_PARAMS);

            // Only causal auth/pivot rules contribute nodes to the 4-node pivot chain
            // (unrelated R-NET-001 lookups must not inflate pivot bonus eligibility).
            boolean isCausalRule = "R-AUTH-001".equals(ruleCode)
                    || "R-AUTH-002".equals(ruleCode)
                    || "R-PIVOT-001".equals(ruleCode);
            rulesBySource.computeIfAbsent(primaryEntityId, k -> new HashSet<>()).add(ruleCode);
            if (isCausalRule) {
                Set<UUID> chainNodes = chainNodesBySource.computeIfAbsent(primaryEntityId, k -> new HashSet<>());
                chainNodes.add(rel.getSourceEntityId());
                chainNodes.add(rel.getTargetEntityId());
                if (pivotTargetsByNode.containsKey(rel.getTargetEntityId())) {
                    chainNodes.addAll(pivotTargetsByNode.get(rel.getTargetEntityId()));
                    rulesBySource.get(primaryEntityId).add("R-PIVOT-001");
                }
            }

            computations.add(new RelComputation(
                    rel, ruleCode, primaryEntityId, supportingEventIds, distinctCount, contribution, params
            ));
        }

        // PASS 2: Evaluate causal pivot bonus deterministically and persist alerts
        int alertsTouched = 0;
        for (RelComputation comp : computations) {
            boolean eligibleForPivotBonus = "R-PIVOT-001".equals(comp.ruleCode())
                    && hasCausalPivotChain(comp.primaryEntityId(), rulesBySource, chainNodesBySource);
            double alertScoreDouble = Math.min(MAX_SCORE, comp.contribution() + (eligibleForPivotBonus ? CAUSAL_PIVOT_BONUS : 0.0));
            int alertScore = (int) Math.round(alertScoreDouble);
            AlertSeverity severity = scoreToSeverity(alertScore);

            MitreAttackMapper.MitreTechnique mitre = mitreMapper.mapRule(comp.ruleCode());

            Map<String, Object> breakdown = new LinkedHashMap<>();
            breakdown.put("ruleCode", comp.ruleCode());
            breakdown.put("baseWeight", comp.params().baseWeight());
            breakdown.put("ruleCap", comp.params().cap());
            breakdown.put("distinctObservationGroups", comp.distinctCount());
            breakdown.put("dampedContribution", comp.contribution());
            breakdown.put("causalPivotBonus", eligibleForPivotBonus ? CAUSAL_PIVOT_BONUS : 0.0);
            breakdown.put("finalAlertScore", alertScore);
            breakdown.put("mitreTechniqueId", mitre.techniqueId());

            Alert alert = alertRepository
                    .findByInvestigationIdAndRuleCodeAndPrimaryEntityId(investigationId, comp.ruleCode(), comp.primaryEntityId())
                    .orElseGet(() -> {
                        Alert created = new Alert();
                        created.setInvestigationId(investigationId);
                        created.setRuleCode(comp.ruleCode());
                        created.setPrimaryEntityId(comp.primaryEntityId());
                        created.setStatus(AlertStatus.OPEN);
                        return created;
                    });

            alert.setTitle(mitre.alertTitle());
            alert.setDescription(comp.rel().getExplanation());
            alert.setSeverity(severity);
            alert.setRiskScore(alertScore);
            alert.setConfidenceScore(comp.rel().getConfidenceScore());
            alert.setMitreTactic(mitre.tactic());
            alert.setMitreTechniqueId(mitre.techniqueId());
            alert.setMitreTechniqueName(mitre.techniqueName());
            alert.setSupportingEventIds(toJson(comp.supportingEventIds().stream().map(UUID::toString).toList()));
            alert.setScoreBreakdown(toJson(breakdown));
            alert = alertRepository.save(alert);
            alertsTouched++;

            // Keep assessment case score strictly aligned with getSummary(): exclude analyst-DISMISSED alerts
            if (alert.getStatus() != AlertStatus.DISMISSED) {
                rawIncidentScores.merge(comp.primaryEntityId(), comp.contribution(), Double::sum);
                if (eligibleForPivotBonus) {
                    activePivotSources.add(comp.primaryEntityId());
                }
                entityScores.merge(comp.rel().getSourceEntityId(), alertScore, Math::max);
                entityScores.merge(comp.rel().getTargetEntityId(), Math.max(0, alertScore - 10), Math::max);
            }
        }

        // Apply strict 4-node causal pivot bonus at the incident level (matching non-dismissed alerts)
        int pivotBonusCount = 0;
        List<Double> finalIncidentScores = new ArrayList<>();
        for (Map.Entry<UUID, Double> entry : rawIncidentScores.entrySet()) {
            UUID sourceId = entry.getKey();
            double baseTotal = entry.getValue();
            boolean hasPivotChain = activePivotSources.contains(sourceId);
            double bonus = hasPivotChain ? CAUSAL_PIVOT_BONUS : 0.0;
            if (hasPivotChain) {
                pivotBonusCount++;
            }
            double incidentScore = Math.min(MAX_SCORE, baseTotal + bonus);
            finalIncidentScores.add(incidentScore);
            entityScores.merge(sourceId, (int) Math.round(incidentScore), Math::max);
        }

        int entitiesUpdated = 0;
        for (ForensicEntity entity : entities) {
            int newRisk = entityScores.getOrDefault(entity.getId(), 0);
            if (entity.getRiskScore() != newRisk) {
                entity.setRiskScore(newRisk);
                entityRepository.save(entity);
            }
            if (newRisk > 0) {
                entitiesUpdated++;
            }
        }

        int caseRiskScore = aggregateCaseRisk(finalIncidentScores);
        return new AssessmentResult(
                caseRiskScore,
                scoreToSeverity(caseRiskScore),
                alertsTouched,
                entitiesUpdated,
                pivotBonusCount
        );
    }

    /**
     * Requires a verified causal chain with >=4 distinct nodes spanning auth failure/success and pivot.
     */
    public boolean hasCausalPivotChain(
            UUID sourceEntityId,
            Map<UUID, Set<String>> rulesBySource,
            Map<UUID, Set<UUID>> chainNodesBySource
    ) {
        Set<String> rules = rulesBySource.getOrDefault(sourceEntityId, Set.of());
        Set<UUID> nodes = chainNodesBySource.getOrDefault(sourceEntityId, Set.of());
        boolean hasAuthPhase = rules.contains("R-AUTH-001") || rules.contains("R-AUTH-002");
        boolean hasPivotPhase = rules.contains("R-PIVOT-001");
        return hasAuthPhase && hasPivotPhase && nodes.size() >= 4;
    }

    private Map<UUID, UUID> buildEventCanonicalMap(List<EventObservationGroup> groups) {
        Map<UUID, UUID> map = new HashMap<>();
        for (EventObservationGroup g : groups) {
            map.put(g.getObservationEventId(), g.getCanonicalEventId());
            map.putIfAbsent(g.getCanonicalEventId(), g.getCanonicalEventId());
        }
        return map;
    }

    private double roundTwo(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
