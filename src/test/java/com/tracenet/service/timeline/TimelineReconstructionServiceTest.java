package com.tracenet.service.timeline;

import com.tracenet.api.timeline.dto.TimelineBucketDto;
import com.tracenet.api.timeline.dto.TimelineMilestoneDto;
import com.tracenet.api.timeline.dto.TimelineResponse;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.ArgumentCaptor;

@ExtendWith(MockitoExtension.class)
class TimelineReconstructionServiceTest {

    @Mock
    private ForensicEventRepository eventRepository;

    private TimelineReconstructionService service;
    private UUID invId;

    @BeforeEach
    void setUp() {
        service = new TimelineReconstructionService(eventRepository);
        invId = UUID.randomUUID();
    }

    @Test
    @DisplayName("Should build ordered timeline with adaptive buckets and key milestones")
    @SuppressWarnings("unchecked")
    void shouldBuildTimelineBucketsAndMilestones() {
        Instant base = Instant.parse("2026-12-30T10:00:00Z");
        List<ForensicEvent> events = List.of(
                makeEvent(base.plusSeconds(0), EventCategory.AUTHENTICATION, EventSeverity.MEDIUM, EventOutcome.FAILURE, "AUTH_FAILED", "alice"),
                makeEvent(base.plusSeconds(20), EventCategory.AUTHENTICATION, EventSeverity.HIGH, EventOutcome.FAILURE, "AUTH_FAILED", "alice"),
                makeEvent(base.plusSeconds(90), EventCategory.AUTHENTICATION, EventSeverity.INFORMATIONAL, EventOutcome.SUCCESS, "AUTH_SUCCESS", "alice"),
                makeEvent(base.plusSeconds(180), EventCategory.NETWORK, EventSeverity.CRITICAL, EventOutcome.SUCCESS, "C2_BEACON", "alice")
        );

        when(eventRepository.findAll(any(Specification.class), any(Sort.class))).thenReturn(events);

        TimelineResponse response = service.buildTimeline(invId, null, null, null, null, null, 0, 100);

        assertThat(response.totalEvents()).isEqualTo(4L);
        assertThat(response.events()).hasSize(4);
        assertThat(response.events().get(0).timestampUtc()).isEqualTo(base);
        assertThat(response.events().get(3).timestampUtc()).isEqualTo(base.plusSeconds(180));

        List<TimelineBucketDto> buckets = response.buckets();
        assertThat(buckets).isNotEmpty();
        assertThat(buckets.stream().mapToLong(TimelineBucketDto::count).sum()).isEqualTo(4L);
        assertThat(buckets.stream().mapToLong(TimelineBucketDto::criticalCount).sum()).isEqualTo(1L);
        assertThat(buckets.stream().mapToLong(TimelineBucketDto::highCount).sum()).isEqualTo(1L);

        List<TimelineMilestoneDto> milestones = response.milestones();
        assertThat(milestones).anyMatch(m -> m.title().contains("Login After Failure"));
        assertThat(milestones).anyMatch(m -> m.title().contains("CRITICAL: C2_BEACON"));

        ArgumentCaptor<Sort> sortCaptor = ArgumentCaptor.forClass(Sort.class);
        verify(eventRepository).findAll(any(Specification.class), sortCaptor.capture());
        List<String> sortProps = sortCaptor.getValue().stream().map(Sort.Order::getProperty).toList();
        assertThat(sortProps).containsExactly("timestampUtc", "rawRecordNumber", "id");
    }

    @Test
    @DisplayName("Should prioritize CRITICAL milestones over earlier HIGH noise while keeping chronological order")
    void shouldPrioritizeCriticalMilestonesOverHighNoise() {
        Instant base = Instant.parse("2026-12-30T10:00:00Z");
        List<ForensicEvent> events = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            events.add(makeEvent(base.plusSeconds(i * 10L), EventCategory.NETWORK,
                    EventSeverity.HIGH, EventOutcome.FAILURE, "HIGH_SCAN_" + i, "alice"));
        }
        ForensicEvent criticalLate = makeEvent(base.plusSeconds(500), EventCategory.ENDPOINT,
                EventSeverity.CRITICAL, EventOutcome.SUCCESS, "RANSOMWARE_EXEC", "root");
        events.add(criticalLate);

        List<TimelineMilestoneDto> milestones = service.extractMilestones(events);
        assertThat(milestones).hasSize(20);
        assertThat(milestones).anyMatch(m -> m.eventId().equals(criticalLate.getId()));
        // Must remain sorted chronologically ascending
        assertThat(milestones.get(milestones.size() - 1).timestampUtc())
                .isEqualTo(criticalLate.getTimestampUtc());
    }

    @Test
    @DisplayName("Should paginate timeline events cleanly while keeping full totalEvents count")
    @SuppressWarnings("unchecked")
    void shouldPaginateTimelineEvents() {
        Instant base = Instant.parse("2026-12-30T10:00:00Z");
        List<ForensicEvent> events = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            events.add(makeEvent(base.plusSeconds(i * 5L), EventCategory.NETWORK,
                    EventSeverity.LOW, EventOutcome.SUCCESS, "FLOW_" + i, "alice"));
        }
        when(eventRepository.findAll(any(Specification.class), any(Sort.class))).thenReturn(events);

        TimelineResponse page1 = service.buildTimeline(invId, null, null, null, null, null, 1, 2);
        assertThat(page1.totalEvents()).isEqualTo(5L);
        assertThat(page1.page()).isEqualTo(1);
        assertThat(page1.size()).isEqualTo(2);
        assertThat(page1.events()).extracting(e -> e.eventType()).containsExactly("FLOW_2", "FLOW_3");
    }

    private ForensicEvent makeEvent(
            Instant ts, EventCategory category, EventSeverity severity,
            EventOutcome outcome, String eventType, String username
    ) {
        ForensicEvent ev = new ForensicEvent();
        ev.setId(UUID.randomUUID());
        ev.setInvestigationId(invId);
        ev.setEvidenceId(UUID.randomUUID());
        ev.setTimestampUtc(ts);
        ev.setCategory(category);
        ev.setSeverity(severity);
        ev.setOutcome(outcome);
        ev.setEventType(eventType);
        ev.setUsername(username);
        ev.setSourceIp("203.0.113.5");
        ev.setHostname("bastion-01");
        ev.setParserName("TEST_PARSER");
        ev.setEventFingerprint("a".repeat(64));
        ev.setRawPayload("sample raw log");
        ev.setParsedAttributes("{}");
        return ev;
    }
}
