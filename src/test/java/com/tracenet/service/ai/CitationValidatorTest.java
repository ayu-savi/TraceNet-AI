package com.tracenet.service.ai;

import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class CitationValidatorTest {

    @Mock
    private ForensicEventRepository eventRepository;

    @Mock
    private ForensicEntityRepository entityRepository;

    @Mock
    private AlertRepository alertRepository;

    private CitationValidator validator;
    private UUID invId;

    @BeforeEach
    void setUp() {
        validator = new CitationValidator(eventRepository, entityRepository, alertRepository);
        invId = UUID.randomUUID();
    }

    @Test
    @DisplayName("Should preserve verified investigation UUIDs and strip hallucinated/foreign ones")
    void shouldValidateAndStripUnverifiedCitations() {
        UUID validEventId = UUID.randomUUID();
        UUID validEntityId = UUID.randomUUID();
        UUID validAlertId = UUID.randomUUID();
        UUID fakeEventId = UUID.randomUUID();

        ForensicEvent ev = new ForensicEvent();
        ev.setId(validEventId);
        ev.setEventType("AUTH_FAILED");

        ForensicEntity ent = new ForensicEntity(invId, EntityType.IP_ADDRESS, "203.0.113.5", "203.0.113.5", Instant.now());
        ent.setId(validEntityId);

        Alert alert = new Alert();
        alert.setId(validAlertId);
        alert.setTitle("Brute Force Detected");

        when(eventRepository.findByIdAndInvestigationId(validEventId, invId)).thenReturn(Optional.of(ev));
        when(entityRepository.findByIdAndInvestigationId(validEntityId, invId)).thenReturn(Optional.of(ent));
        when(alertRepository.findByIdAndInvestigationId(validAlertId, invId)).thenReturn(Optional.of(alert));
        when(eventRepository.findByIdAndInvestigationId(fakeEventId, invId)).thenReturn(Optional.empty());

        String raw = String.format(
                "Observed brute force [alert:%s] from [entity:%s] on [event:%s] and bogus [event:%s].",
                validAlertId, validEntityId, validEventId, fakeEventId
        );

        CitationValidator.ValidationResult result = validator.validateAndStrip(invId, raw);

        assertThat(result.unverifiedStripped()).isEqualTo(1);
        assertThat(result.verifiedCitations()).hasSize(3);
        assertThat(result.sanitizedContent()).contains("[alert:" + validAlertId + "]");
        assertThat(result.sanitizedContent()).contains("[entity:" + validEntityId + "]");
        assertThat(result.sanitizedContent()).contains("[event:" + validEventId + "]");
        assertThat(result.sanitizedContent()).doesNotContain(fakeEventId.toString());
        assertThat(result.sanitizedContent()).contains("[unverified citation removed]");
    }
}
