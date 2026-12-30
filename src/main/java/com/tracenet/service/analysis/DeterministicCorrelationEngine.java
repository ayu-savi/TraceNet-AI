package com.tracenet.service.analysis;

import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.relationship.EntityRelationship;
import com.tracenet.domain.relationship.EntityRelationshipRepository;
import com.tracenet.domain.relationship.RelationshipEvidence;
import com.tracenet.domain.relationship.RelationshipEvidenceRepository;
import com.tracenet.domain.relationship.RelationshipType;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Service
public class DeterministicCorrelationEngine {

    public static final String RULE_BRUTE_FORCE = "R-AUTH-001";
    public static final String RULE_LOGIN_AFTER_FAILURE = "R-AUTH-002";
    public static final String RULE_NETWORK_COMM = "R-NET-001";
    public static final String RULE_PIVOT = "R-PIVOT-001";

    private static final int BRUTE_FORCE_THRESHOLD = 3;
    private static final Duration BRUTE_FORCE_WINDOW = Duration.ofMinutes(5);
    private static final Duration LOGIN_AFTER_FAIL_WINDOW = Duration.ofMinutes(15);
    private static final Duration PIVOT_WINDOW = Duration.ofMinutes(30);

    public record EntityKey(EntityType type, String normalizedValue) {}

    private final EntityNormalizer normalizer;
    private final EntityRelationshipRepository relationshipRepository;
    private final RelationshipEvidenceRepository evidenceLinkRepository;

    public DeterministicCorrelationEngine(
            EntityNormalizer normalizer,
            EntityRelationshipRepository relationshipRepository,
            RelationshipEvidenceRepository evidenceLinkRepository
    ) {
        this.normalizer = normalizer;
        this.relationshipRepository = relationshipRepository;
        this.evidenceLinkRepository = evidenceLinkRepository;
    }

    public int correlate(
            UUID investigationId,
            List<ForensicEvent> chronologicalEvents,
            Map<EntityKey, ForensicEntity> entityIndex
    ) {
        if (chronologicalEvents == null || chronologicalEvents.isEmpty() || entityIndex.isEmpty()) {
            return 0;
        }

        int relationshipsTouched = 0;
        relationshipsTouched += correlateBruteForce(investigationId, chronologicalEvents, entityIndex);
        relationshipsTouched += correlateLoginAfterFailure(investigationId, chronologicalEvents, entityIndex);
        relationshipsTouched += correlateNetworkCommunication(investigationId, chronologicalEvents, entityIndex);
        relationshipsTouched += correlatePivot(investigationId, chronologicalEvents, entityIndex);
        return relationshipsTouched;
    }

    /**
     * R-AUTH-001: >=3 failed auth attempts from same source IP against same target host/user within 5 minutes.
     */
    private int correlateBruteForce(
            UUID investigationId,
            List<ForensicEvent> events,
            Map<EntityKey, ForensicEntity> entityIndex
    ) {
        Map<String, List<ForensicEvent>> failuresBySourceTarget = new LinkedHashMap<>();
        for (ForensicEvent ev : events) {
            if (!isAuthFailure(ev) || ev.getSourceIp() == null) {
                continue;
            }
            String srcNorm = normalizer.normalize(EntityType.IP_ADDRESS, ev.getSourceIp());
            if (srcNorm == null) {
                continue;
            }
            EntityKey targetKey = resolveAuthTargetKey(ev);
            if (targetKey == null) {
                continue;
            }
            String groupKey = srcNorm + "|" + targetKey.type().name() + "|" + targetKey.normalizedValue();
            failuresBySourceTarget.computeIfAbsent(groupKey, k -> new ArrayList<>()).add(ev);
        }

        int count = 0;
        for (Map.Entry<String, List<ForensicEvent>> entry : failuresBySourceTarget.entrySet()) {
            List<ForensicEvent> group = entry.getValue();
            if (group.size() < BRUTE_FORCE_THRESHOLD) {
                continue;
            }
            List<ForensicEvent> burstEvents = findBurstEvents(group, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW);
            if (burstEvents.isEmpty()) {
                continue;
            }
            ForensicEvent sample = burstEvents.get(0);
            ForensicEntity src = entityIndex.get(new EntityKey(EntityType.IP_ADDRESS,
                    normalizer.normalize(EntityType.IP_ADDRESS, sample.getSourceIp())));
            ForensicEntity tgt = entityIndex.get(resolveAuthTargetKey(sample));
            if (src == null || tgt == null || src.getId().equals(tgt.getId())) {
                continue;
            }

            String explanation = String.format(
                    "%s: %d failed authentication attempts from %s targeting %s within a %d-minute window.",
                    RULE_BRUTE_FORCE, burstEvents.size(), src.getNormalizedValue(), tgt.getNormalizedValue(),
                    BRUTE_FORCE_WINDOW.toMinutes()
            );
            upsertRelationship(
                    investigationId,
                    src,
                    tgt,
                    RelationshipType.BRUTE_FORCE_TARGET,
                    RULE_BRUTE_FORCE,
                    new BigDecimal("0.90"),
                    explanation,
                    burstEvents
            );
            count++;
        }
        return count;
    }

    /**
     * R-AUTH-002: Successful authentication preceded by >=1 failure for the same source/user within 15 minutes.
     */
    private int correlateLoginAfterFailure(
            UUID investigationId,
            List<ForensicEvent> events,
            Map<EntityKey, ForensicEntity> entityIndex
    ) {
        Map<String, List<ForensicEvent>> recentFailures = new HashMap<>();
        int count = 0;

        for (ForensicEvent ev : events) {
            if (ev.getCategory() != EventCategory.AUTHENTICATION || ev.getSourceIp() == null) {
                continue;
            }
            String srcNorm = normalizer.normalize(EntityType.IP_ADDRESS, ev.getSourceIp());
            String userNorm = normalizer.normalize(EntityType.USER_ACCOUNT, ev.getUsername());
            if (srcNorm == null || userNorm == null) {
                continue;
            }
            String pairKey = srcNorm + "|" + userNorm;

            if (ev.getOutcome() == EventOutcome.FAILURE) {
                recentFailures.computeIfAbsent(pairKey, k -> new ArrayList<>()).add(ev);
            } else if (ev.getOutcome() == EventOutcome.SUCCESS) {
                List<ForensicEvent> prior = recentFailures.getOrDefault(pairKey, List.of()).stream()
                        .filter(fail -> !fail.getTimestampUtc().isAfter(ev.getTimestampUtc())
                                && Duration.between(fail.getTimestampUtc(), ev.getTimestampUtc())
                                        .compareTo(LOGIN_AFTER_FAIL_WINDOW) <= 0)
                        .toList();
                if (prior.isEmpty()) {
                    continue;
                }
                ForensicEntity src = entityIndex.get(new EntityKey(EntityType.IP_ADDRESS, srcNorm));
                ForensicEntity user = entityIndex.get(new EntityKey(EntityType.USER_ACCOUNT, userNorm));
                if (src == null || user == null) {
                    continue;
                }
                List<ForensicEvent> supporting = new ArrayList<>(prior);
                supporting.add(ev);
                String explanation = String.format(
                        "%s: Successful login by %s from %s following %d prior failure(s) within %d minutes.",
                        RULE_LOGIN_AFTER_FAILURE, userNorm, srcNorm, prior.size(), LOGIN_AFTER_FAIL_WINDOW.toMinutes()
                );
                upsertRelationship(
                        investigationId,
                        src,
                        user,
                        RelationshipType.LOGIN_AFTER_FAILURE,
                        RULE_LOGIN_AFTER_FAILURE,
                        new BigDecimal("0.92"),
                        explanation,
                        supporting
                );
                count++;
            }
        }
        return count;
    }

    /**
     * R-NET-001: Direct communication from source IP to destination IP or queried domain.
     */
    private int correlateNetworkCommunication(
            UUID investigationId,
            List<ForensicEvent> events,
            Map<EntityKey, ForensicEntity> entityIndex
    ) {
        Map<String, List<ForensicEvent>> comms = new LinkedHashMap<>();
        Map<String, EntityKey[]> pairEntities = new HashMap<>();

        for (ForensicEvent ev : events) {
            if (ev.getSourceIp() == null) {
                continue;
            }
            String srcNorm = normalizer.normalize(EntityType.IP_ADDRESS, ev.getSourceIp());
            if (srcNorm == null) {
                continue;
            }
            EntityKey srcKey = new EntityKey(EntityType.IP_ADDRESS, srcNorm);

            if (ev.getDestinationIp() != null) {
                String dstNorm = normalizer.normalize(EntityType.IP_ADDRESS, ev.getDestinationIp());
                if (dstNorm != null && !dstNorm.equals(srcNorm)) {
                    EntityKey dstKey = new EntityKey(EntityType.IP_ADDRESS, dstNorm);
                    String mapKey = srcKey.normalizedValue() + "|IP|" + dstNorm;
                    comms.computeIfAbsent(mapKey, k -> new ArrayList<>()).add(ev);
                    pairEntities.putIfAbsent(mapKey, new EntityKey[]{srcKey, dstKey});
                }
            }
            if (ev.getDomain() != null) {
                String domNorm = normalizer.normalize(EntityType.DOMAIN, ev.getDomain());
                if (domNorm != null) {
                    EntityKey domKey = new EntityKey(EntityType.DOMAIN, domNorm);
                    String mapKey = srcKey.normalizedValue() + "|DOM|" + domNorm;
                    comms.computeIfAbsent(mapKey, k -> new ArrayList<>()).add(ev);
                    pairEntities.putIfAbsent(mapKey, new EntityKey[]{srcKey, domKey});
                }
            }
        }

        int count = 0;
        for (Map.Entry<String, List<ForensicEvent>> entry : comms.entrySet()) {
            EntityKey[] keys = pairEntities.get(entry.getKey());
            ForensicEntity src = entityIndex.get(keys[0]);
            ForensicEntity dst = entityIndex.get(keys[1]);
            if (src == null || dst == null || src.getId().equals(dst.getId())) {
                continue;
            }
            RelationshipType relType = dst.getEntityType() == EntityType.DOMAIN
                    ? RelationshipType.QUERIED_DOMAIN
                    : RelationshipType.COMMUNICATED_WITH;
            List<ForensicEvent> supporting = entry.getValue();
            String explanation = String.format(
                    "%s: %s communicated with %s across %d observed event(s).",
                    RULE_NETWORK_COMM, src.getNormalizedValue(), dst.getNormalizedValue(), supporting.size()
            );
            upsertRelationship(
                    investigationId,
                    src,
                    dst,
                    relType,
                    RULE_NETWORK_COMM,
                    new BigDecimal("0.85"),
                    explanation,
                    supporting
            );
            count++;
        }
        return count;
    }

    /**
     * R-PIVOT-001: Authenticated host/user initiates subsequent connection to another host or destination IP within 30 minutes.
     */
    private int correlatePivot(
            UUID investigationId,
            List<ForensicEvent> events,
            Map<EntityKey, ForensicEntity> entityIndex
    ) {
        List<ForensicEvent> successfulAuths = new ArrayList<>();
        int count = 0;

        for (ForensicEvent ev : events) {
            if (ev.getCategory() == EventCategory.AUTHENTICATION
                    && ev.getOutcome() == EventOutcome.SUCCESS
                    && ev.getHostname() != null
                    && ev.getUsername() != null) {
                successfulAuths.add(ev);
                continue;
            }

            if (ev.getDestinationIp() == null && ev.getHostname() == null) {
                continue;
            }
            String userNorm = normalizer.normalize(EntityType.USER_ACCOUNT, ev.getUsername());
            if (userNorm == null) {
                continue;
            }

            for (ForensicEvent auth : successfulAuths) {
                if (auth.getTimestampUtc().isAfter(ev.getTimestampUtc())) {
                    continue;
                }
                Duration elapsed = Duration.between(auth.getTimestampUtc(), ev.getTimestampUtc());
                if (elapsed.compareTo(PIVOT_WINDOW) > 0) {
                    continue;
                }
                String authUser = normalizer.normalize(EntityType.USER_ACCOUNT, auth.getUsername());
                String authHost = normalizer.normalize(EntityType.HOSTNAME, auth.getHostname());
                if (authUser == null || authHost == null || !authUser.equals(userNorm)) {
                    continue;
                }

                EntityKey targetKey = null;
                if (ev.getDestinationIp() != null) {
                    String dstIp = normalizer.normalize(EntityType.IP_ADDRESS, ev.getDestinationIp());
                    if (dstIp != null) {
                        targetKey = new EntityKey(EntityType.IP_ADDRESS, dstIp);
                    }
                } else if (ev.getHostname() != null) {
                    String evHost = normalizer.normalize(EntityType.HOSTNAME, ev.getHostname());
                    if (evHost != null && !evHost.equals(authHost)) {
                        targetKey = new EntityKey(EntityType.HOSTNAME, evHost);
                    }
                }

                if (targetKey == null) {
                    continue;
                }

                ForensicEntity srcHost = entityIndex.get(new EntityKey(EntityType.HOSTNAME, authHost));
                ForensicEntity target = entityIndex.get(targetKey);
                if (srcHost == null || target == null || srcHost.getId().equals(target.getId())) {
                    continue;
                }

                String explanation = String.format(
                        "%s: Account %s authenticated to %s and subsequently pivoted to %s within %d minutes.",
                        RULE_PIVOT, authUser, authHost, target.getNormalizedValue(), Math.max(1, elapsed.toMinutes())
                );
                upsertRelationship(
                        investigationId,
                        srcHost,
                        target,
                        RelationshipType.PIVOTED_TO,
                        RULE_PIVOT,
                        new BigDecimal("0.88"),
                        explanation,
                        List.of(auth, ev)
                );
                count++;
            }
        }
        return count;
    }

    private List<ForensicEvent> findBurstEvents(List<ForensicEvent> sortedEvents, int threshold, Duration window) {
        Set<ForensicEvent> matched = new LinkedHashSet<>();
        for (int i = 0; i < sortedEvents.size(); i++) {
            Instant start = sortedEvents.get(i).getTimestampUtc();
            Instant end = start.plus(window);
            List<ForensicEvent> slice = new ArrayList<>();
            for (int j = i; j < sortedEvents.size(); j++) {
                ForensicEvent candidate = sortedEvents.get(j);
                if (!candidate.getTimestampUtc().isAfter(end)) {
                    slice.add(candidate);
                } else {
                    break;
                }
            }
            if (slice.size() >= threshold) {
                matched.addAll(slice);
            }
        }
        return new ArrayList<>(matched);
    }

    private EntityKey resolveAuthTargetKey(ForensicEvent ev) {
        if (ev.getHostname() != null) {
            String host = normalizer.normalize(EntityType.HOSTNAME, ev.getHostname());
            if (host != null) {
                return new EntityKey(EntityType.HOSTNAME, host);
            }
        }
        if (ev.getUsername() != null) {
            String user = normalizer.normalize(EntityType.USER_ACCOUNT, ev.getUsername());
            if (user != null) {
                return new EntityKey(EntityType.USER_ACCOUNT, user);
            }
        }
        return null;
    }

    private boolean isAuthFailure(ForensicEvent ev) {
        return ev.getCategory() == EventCategory.AUTHENTICATION && ev.getOutcome() == EventOutcome.FAILURE;
    }

    private void upsertRelationship(
            UUID investigationId,
            ForensicEntity source,
            ForensicEntity target,
            RelationshipType type,
            String ruleCode,
            BigDecimal confidence,
            String explanation,
            List<ForensicEvent> supportingEvents
    ) {
        EntityRelationship rel = relationshipRepository
                .findByInvestigationIdAndSourceEntityIdAndTargetEntityIdAndRelationshipType(
                        investigationId, source.getId(), target.getId(), type)
                .orElseGet(() -> {
                    EntityRelationship created = new EntityRelationship();
                    created.setInvestigationId(investigationId);
                    created.setSourceEntityId(source.getId());
                    created.setTargetEntityId(target.getId());
                    created.setRelationshipType(type);
                    return created;
                });

        rel.setRuleCode(ruleCode);
        rel.setConfidenceScore(confidence);
        rel.setExplanation(explanation);

        Instant first = null;
        Instant last = null;
        for (ForensicEvent ev : supportingEvents) {
            Instant ts = ev.getTimestampUtc();
            if (ts != null) {
                if (first == null || ts.isBefore(first)) first = ts;
                if (last == null || ts.isAfter(last)) last = ts;
            }
        }
        if (rel.getFirstSeenUtc() == null || (first != null && first.isBefore(rel.getFirstSeenUtc()))) {
            rel.setFirstSeenUtc(first);
        }
        if (rel.getLastSeenUtc() == null || (last != null && last.isAfter(rel.getLastSeenUtc()))) {
            rel.setLastSeenUtc(last);
        }

        rel = relationshipRepository.save(rel);

        int linkedCount = 0;
        for (ForensicEvent ev : supportingEvents) {
            if (!evidenceLinkRepository.existsByRelationshipIdAndEventId(rel.getId(), ev.getId())) {
                evidenceLinkRepository.save(new RelationshipEvidence(rel.getId(), ev.getId(), ev.getEvidenceId()));
                linkedCount++;
            }
        }
        int totalEvents = Math.max(rel.getSupportingEventCount(), supportingEvents.size());
        if (rel.getId() != null && linkedCount > 0) {
            totalEvents = Math.max(totalEvents, evidenceLinkRepository.findByRelationshipId(rel.getId()).size());
        }
        rel.setSupportingEventCount(totalEvents);
        rel.setWeight(Math.max(1, totalEvents));
        relationshipRepository.save(rel);
    }
}
