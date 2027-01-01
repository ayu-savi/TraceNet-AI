package com.tracenet.service.analysis;

import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.relationship.EventObservationGroup;
import com.tracenet.domain.relationship.EventObservationGroupRepository;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.*;

@Service
public class EventObservationGroupService {

    private static final Duration MATCH_WINDOW = Duration.ofSeconds(1);

    private final EventObservationGroupRepository groupRepository;

    public EventObservationGroupService(EventObservationGroupRepository groupRepository) {
        this.groupRepository = groupRepository;
    }

    /**
     * Groups non-destructive cross-sensor duplicate observations per DATABASE_DESIGN.md §2.15:
     * - Explicit Null Non-Match: srcIp, dstIp, action, and outcome must all be non-null.
     * - Cross-evidence only (evidenceId must differ).
     * - Within <= 1.0s timestamp window.
     * - Ambiguity rejection: if >1 candidates match, skip grouping rather than greedily merging.
     */
    public int buildGroups(UUID investigationId, List<ForensicEvent> chronologicalEvents) {
        if (chronologicalEvents == null || chronologicalEvents.size() < 2) {
            return 0;
        }

        List<EventObservationGroup> existing = groupRepository.findByInvestigationId(investigationId);
        Set<UUID> alreadyGrouped = new HashSet<>();
        Map<UUID, UUID> canonicalToGroup = new HashMap<>();
        for (EventObservationGroup g : existing) {
            alreadyGrouped.add(g.getObservationEventId());
            canonicalToGroup.putIfAbsent(g.getCanonicalEventId(), g.getGroupId());
        }

        Map<String, List<ForensicEvent>> buckets = new LinkedHashMap<>();
        for (ForensicEvent event : chronologicalEvents) {
            if (!hasMandatoryQuad(event)) {
                continue;
            }
            String quadKey = buildQuadKey(event);
            buckets.computeIfAbsent(quadKey, k -> new ArrayList<>()).add(event);
        }

        int created = 0;
        for (List<ForensicEvent> bucket : buckets.values()) {
            if (bucket.size() < 2) {
                continue;
            }
            // Pre-identify every event that participates in an ambiguous cross-sensor window (>1 candidate)
            Set<UUID> ambiguousIds = new HashSet<>();
            for (int i = 0; i < bucket.size(); i++) {
                ForensicEvent current = bucket.get(i);
                int matchCount = 0;
                for (int j = 0; j < bucket.size(); j++) {
                    if (i == j) {
                        continue;
                    }
                    ForensicEvent other = bucket.get(j);
                    if (other.getEvidenceId().equals(current.getEvidenceId())) {
                        continue;
                    }
                    Duration delta = Duration.between(current.getTimestampUtc(), other.getTimestampUtc()).abs();
                    if (delta.compareTo(MATCH_WINDOW) <= 0) {
                        matchCount++;
                        if (matchCount > 1) {
                            ambiguousIds.add(current.getId());
                            break;
                        }
                    }
                }
            }

            for (int i = 0; i < bucket.size(); i++) {
                ForensicEvent canonical = bucket.get(i);
                if (alreadyGrouped.contains(canonical.getId()) || ambiguousIds.contains(canonical.getId())) {
                    continue;
                }
                List<ForensicEvent> candidates = new ArrayList<>();
                for (int j = i + 1; j < bucket.size(); j++) {
                    ForensicEvent other = bucket.get(j);
                    if (other.getEvidenceId().equals(canonical.getEvidenceId())) {
                        continue;
                    }
                    if (alreadyGrouped.contains(other.getId()) || ambiguousIds.contains(other.getId())) {
                        continue;
                    }
                    Duration delta = Duration.between(canonical.getTimestampUtc(), other.getTimestampUtc()).abs();
                    if (delta.compareTo(MATCH_WINDOW) <= 0) {
                        candidates.add(other);
                    } else if (other.getTimestampUtc().isAfter(canonical.getTimestampUtc().plus(MATCH_WINDOW))) {
                        break;
                    }
                }

                // Ambiguity rejection: only link when there is exactly 1 unambiguous cross-sensor match
                if (candidates.size() == 1) {
                    ForensicEvent matched = candidates.get(0);
                    UUID groupId = canonicalToGroup.computeIfAbsent(canonical.getId(), k -> UUID.randomUUID());
                    if (!groupRepository.existsByGroupIdAndObservationEventId(groupId, matched.getId())) {
                        groupRepository.save(new EventObservationGroup(
                                groupId,
                                investigationId,
                                canonical.getId(),
                                matched.getId(),
                                BigDecimal.ONE
                        ));
                        alreadyGrouped.add(matched.getId());
                        created++;
                    }
                }
            }
        }
        return created;
    }

    public List<EventObservationGroup> findByInvestigationId(UUID investigationId) {
        return groupRepository.findByInvestigationId(investigationId);
    }

    private boolean hasMandatoryQuad(ForensicEvent event) {
        return event.getSourceIp() != null && !event.getSourceIp().isBlank()
                && event.getDestinationIp() != null && !event.getDestinationIp().isBlank()
                && event.getAction() != null && !event.getAction().isBlank()
                && event.getHostname() != null && !event.getHostname().isBlank()
                && event.getOutcome() != null && event.getOutcome() != EventOutcome.UNKNOWN
                && event.getTimestampUtc() != null;
    }

    private String buildQuadKey(ForensicEvent event) {
        String user = event.getUsername() != null ? event.getUsername().trim().toLowerCase(Locale.ROOT) : "";
        return String.join("|",
                event.getHostname().trim().toLowerCase(Locale.ROOT),
                event.getSourceIp().trim().toLowerCase(Locale.ROOT),
                event.getDestinationIp().trim().toLowerCase(Locale.ROOT),
                event.getAction().trim().toUpperCase(Locale.ROOT),
                event.getOutcome().name(),
                user
        );
    }
}
