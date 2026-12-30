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
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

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
