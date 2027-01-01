package com.tracenet.service.timeline;

import com.tracenet.api.event.dto.ForensicEventResponse;
import com.tracenet.api.timeline.dto.TimelineBucketDto;
import com.tracenet.api.timeline.dto.TimelineMilestoneDto;
import com.tracenet.api.timeline.dto.TimelineResponse;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Service
public class TimelineReconstructionService {

    private static final int TARGET_MAX_BUCKETS = 30;
    private static final int MAX_MILESTONES = 20;

    private final ForensicEventRepository eventRepository;

    public TimelineReconstructionService(ForensicEventRepository eventRepository) {
        this.eventRepository = eventRepository;
    }

    @Transactional(readOnly = true)
    public TimelineResponse buildTimeline(
            UUID investigationId,
            Instant startUtc,
            Instant endUtc,
            Set<EventCategory> categories,
            Set<EventSeverity> severities,
            String search,
            int page,
            int size
    ) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 500);

        Specification<ForensicEvent> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("investigationId"), investigationId));
            if (startUtc != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("timestampUtc"), startUtc));
            }
            if (endUtc != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("timestampUtc"), endUtc));
            }
            if (categories != null && !categories.isEmpty()) {
                predicates.add(root.get("category").in(categories));
            }
            if (severities != null && !severities.isEmpty()) {
                predicates.add(root.get("severity").in(severities));
            }
            if (StringUtils.hasText(search)) {
                String pattern = "%" + search.trim().toLowerCase(Locale.ROOT) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("rawPayload")), pattern),
                        cb.like(cb.lower(root.get("eventType")), pattern),
                        cb.like(cb.lower(root.get("sourceIp")), pattern),
                        cb.like(cb.lower(root.get("destinationIp")), pattern),
                        cb.like(cb.lower(root.get("username")), pattern),
                        cb.like(cb.lower(root.get("hostname")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        // Deterministic ordering: timestampUtc ASC, rawRecordNumber ASC, id ASC
        Sort deterministicSort = Sort.by(
                Sort.Order.asc("timestampUtc"),
                Sort.Order.asc("rawRecordNumber"),
                Sort.Order.asc("id")
        );
        List<ForensicEvent> allEvents = eventRepository.findAll(spec, deterministicSort);
        long totalEvents = allEvents.size();

        int fromIndex = Math.min(safePage * safeSize, allEvents.size());
        int toIndex = Math.min(fromIndex + safeSize, allEvents.size());
        List<ForensicEventResponse> pagedEvents = allEvents.subList(fromIndex, toIndex).stream()
                .map(this::toEventResponse)
                .toList();

        List<TimelineBucketDto> buckets = buildDensityBuckets(allEvents);
        List<TimelineMilestoneDto> milestones = extractMilestones(allEvents);

        return new TimelineResponse(pagedEvents, buckets, milestones, totalEvents, safePage, safeSize);
    }

    public List<TimelineBucketDto> buildDensityBuckets(List<ForensicEvent> sortedEvents) {
        if (sortedEvents == null || sortedEvents.isEmpty()) {
            return List.of();
        }
        List<ForensicEvent> timestamped = sortedEvents.stream()
                .filter(e -> e.getTimestampUtc() != null)
                .toList();
        if (timestamped.isEmpty()) {
            return List.of();
        }
        Instant minTs = timestamped.get(0).getTimestampUtc();
        Instant maxTs = timestamped.get(timestamped.size() - 1).getTimestampUtc();
        long spanSeconds = Math.max(1L, Duration.between(minTs, maxTs).getSeconds());
        long bucketSeconds = chooseBucketSeconds(spanSeconds);

        Map<Long, long[]> counts = new LinkedHashMap<>();
        long originEpoch = (minTs.getEpochSecond() / bucketSeconds) * bucketSeconds;

        for (ForensicEvent ev : timestamped) {
            long idx = Math.max(0L, (ev.getTimestampUtc().getEpochSecond() - originEpoch) / bucketSeconds);
            long[] arr = counts.computeIfAbsent(idx, k -> new long[3]); // [total, critical, high]
            arr[0]++;
            if (ev.getSeverity() == EventSeverity.CRITICAL) {
                arr[1]++;
            } else if (ev.getSeverity() == EventSeverity.HIGH) {
                arr[2]++;
            }
        }

        List<TimelineBucketDto> result = new ArrayList<>();
        for (Map.Entry<Long, long[]> entry : counts.entrySet()) {
            Instant start = Instant.ofEpochSecond(originEpoch + entry.getKey() * bucketSeconds);
            Instant end = start.plusSeconds(bucketSeconds);
            long[] arr = entry.getValue();
            result.add(new TimelineBucketDto(start, end, arr[0], arr[1], arr[2]));
        }
        result.sort(Comparator.comparing(TimelineBucketDto::bucketStartUtc));
        return result;
    }

    public List<TimelineMilestoneDto> extractMilestones(List<ForensicEvent> sortedEvents) {
        if (sortedEvents == null || sortedEvents.isEmpty()) {
            return List.of();
        }

        record ScoredMilestone(int priority, TimelineMilestoneDto dto) {}

        Set<String> failedUsers = new HashSet<>();
        List<ScoredMilestone> candidates = new ArrayList<>();

        for (ForensicEvent ev : sortedEvents) {
            if (ev.getCategory() == EventCategory.AUTHENTICATION && ev.getUsername() != null) {
                if (ev.getOutcome() == EventOutcome.FAILURE) {
                    failedUsers.add(ev.getUsername().toLowerCase(Locale.ROOT));
                } else if (ev.getOutcome() == EventOutcome.SUCCESS
                        && failedUsers.remove(ev.getUsername().toLowerCase(Locale.ROOT))) {
                    int prio = ev.getSeverity() == EventSeverity.CRITICAL ? 3 : 2;
                    candidates.add(new ScoredMilestone(
                            prio,
                            new TimelineMilestoneDto(
                                    ev.getId(),
                                    ev.getTimestampUtc(),
                                    "Login After Failure: " + ev.getUsername(),
                                    describeEvent(ev),
                                    ev.getId(),
                                    ev.getSeverity() == EventSeverity.CRITICAL ? EventSeverity.CRITICAL : EventSeverity.HIGH,
                                    ev.getCategory()
                            )
                    ));
                    continue;
                }
            }

            boolean isCritical = ev.getSeverity() == EventSeverity.CRITICAL;
            boolean isHigh = ev.getSeverity() == EventSeverity.HIGH;
            boolean privEsc = ev.getEventType() != null && ev.getEventType().toUpperCase(Locale.ROOT).contains("PRIVILEGE");

            if (isCritical || isHigh || privEsc) {
                int prio = isCritical ? 3 : (privEsc ? 2 : 1);
                String title = privEsc
                        ? "Privilege Escalation"
                        : ev.getSeverity().name() + ": " + ev.getEventType();
                candidates.add(new ScoredMilestone(
                        prio,
                        new TimelineMilestoneDto(
                                ev.getId(),
                                ev.getTimestampUtc(),
                                title,
                                describeEvent(ev),
                                ev.getId(),
                                ev.getSeverity(),
                                ev.getCategory()
                        )
                ));
            }
        }

        // Prioritize CRITICAL / Login-After-Failure / Privilege-Escalation over earlier HIGH noise,
        // then restore chronological UTC order for display.
        return candidates.stream()
                .sorted(Comparator.comparingInt(ScoredMilestone::priority).reversed()
                        .thenComparing(m -> m.dto().timestampUtc(), Comparator.nullsLast(Comparator.naturalOrder())))
                .limit(MAX_MILESTONES)
                .map(ScoredMilestone::dto)
                .sorted(Comparator.comparing(TimelineMilestoneDto::timestampUtc, Comparator.nullsLast(Comparator.naturalOrder())))
                .toList();
    }

    private long chooseBucketSeconds(long spanSeconds) {
        long[] presets = {60, 300, 900, 1800, 3600, 21600, 86400};
        for (long candidate : presets) {
            if (Math.ceil((double) spanSeconds / candidate) <= TARGET_MAX_BUCKETS) {
                return candidate;
            }
        }
        return Math.max(86400L, (long) Math.ceil((double) spanSeconds / TARGET_MAX_BUCKETS));
    }

    private String describeEvent(ForensicEvent ev) {
        StringBuilder sb = new StringBuilder();
        if (ev.getSourceIp() != null) sb.append("from ").append(ev.getSourceIp()).append(' ');
        if (ev.getDestinationIp() != null) sb.append("to ").append(ev.getDestinationIp()).append(' ');
        if (ev.getUsername() != null) sb.append("user=").append(ev.getUsername()).append(' ');
        if (ev.getHostname() != null) sb.append("host=").append(ev.getHostname());
        String desc = sb.toString().trim();
        return desc.isEmpty() ? ev.getEventType() : desc;
    }

    private ForensicEventResponse toEventResponse(ForensicEvent ev) {
        return new ForensicEventResponse(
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
        );
    }
}
