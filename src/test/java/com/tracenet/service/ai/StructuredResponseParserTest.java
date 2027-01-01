package com.tracenet.service.ai;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.ContextFreshnessDto;
import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.ai.QuestionIntent;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.threatintel.ThreatIndicator;
import com.tracenet.domain.threatintel.ThreatIndicatorRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class StructuredResponseParserTest {

    @Mock private ForensicEventRepository eventRepository;
    @Mock private ForensicEntityRepository entityRepository;
    @Mock private AlertRepository alertRepository;
    @Mock private EvidenceRepository evidenceRepository;
    @Mock private ThreatIndicatorRepository indicatorRepository;

    @Test
    void parsesFencedStructuredJsonAndStripsUnverifiedCitations() {
        UUID invId = UUID.randomUUID();
        UUID validEventId = UUID.randomUUID();
        UUID validIndicatorId = UUID.randomUUID();
        UUID bogusId = UUID.randomUUID();

        ForensicEvent ev = new ForensicEvent();
        ev.setId(validEventId);
        ev.setEventType("SSH_LOGIN_FAILED");
        ev.setTimestampUtc(Instant.parse("2026-12-30T10:00:00Z"));

        ThreatIndicator ind = new ThreatIndicator();
        ind.setId(validIndicatorId);
        ind.setNormalizedValue("1.2.3.4");

        CitationValidator validator = new CitationValidator(eventRepository, entityRepository, alertRepository);
        validator.setExtendedRepositories(evidenceRepository, indicatorRepository);

        when(eventRepository.findByIdAndInvestigationId(validEventId, invId)).thenReturn(Optional.of(ev));
        when(indicatorRepository.findByIdAndInvestigationId(validIndicatorId, invId)).thenReturn(Optional.of(ind));
        when(eventRepository.findByIdAndInvestigationId(bogusId, invId)).thenReturn(Optional.empty());

        StructuredResponseParser parser = new StructuredResponseParser(new ObjectMapper(), validator);
        String llmJson = """
                ```json
                {
                  "dominantClassification": "ANALYTICAL_INFERENCE",
                  "mainAnswer": "Observed SSH failure [event:%s] and external intel [indicator:%s], ignoring fake [event:%s].",
                  "conciseExplanation": "Combined local + external signals.",
                  "keyFindings": [
                    {
                      "title": "Failed SSH Login",
                      "explanation": "Matched event [event:%s].",
                      "epistemicClassification": "OBSERVED",
                      "confidenceExplanation": "Direct log record."
                    }
                  ],
                  "analyticalInferences": ["Possible credential brute force."],
                  "unverifiedHypotheses": ["Attacker may have rotated credentials."],
                  "uncertaintiesAndLimitations": ["No EDR telemetry available."]
                }
                ```
                """.formatted(validEventId, validIndicatorId, bogusId, validEventId);

        ContextFreshnessDto freshness = new ContextFreshnessDto(
                Instant.now(), "fp-1", false, 1, 1, 0, 1, 1, 1, 0, List.of());
        StructuredResponseParser.ParsedStructuredResult res = parser.parseOrFallback(
                invId, llmJson, QuestionIntent.ATTACK_SEQUENCE, freshness);

        assertThat(res.fallbackUsed()).isFalse();
        assertThat(res.unverifiedStripped()).isEqualTo(1);
        assertThat(res.sanitizedAnswerText()).doesNotContain(bogusId.toString());
        assertThat(res.structuredResponse().dominantClassification())
                .isEqualTo(EpistemicClassification.ANALYTICAL_INFERENCE);
        assertThat(res.structuredResponse().evidenceReferences()).hasSize(1);
        assertThat(res.structuredResponse().externalIntelligenceReferences()).hasSize(1);
        assertThat(res.structuredResponse().keyFindings()).hasSize(1);
        assertThat(res.structuredResponse().keyFindings().get(0).epistemicClassification())
                .isEqualTo(EpistemicClassification.OBSERVED);
        assertThat(res.structuredResponse().unverifiedHypotheses()).hasSize(1);
    }

    @Test
    void fallsBackSafelyOnMalformedJsonWithoutFabricatingFindings() {
        UUID invId = UUID.randomUUID();
        CitationValidator validator = new CitationValidator(eventRepository, entityRepository, alertRepository);
        StructuredResponseParser parser = new StructuredResponseParser(new ObjectMapper(), validator);

        ContextFreshnessDto freshness = new ContextFreshnessDto(
                Instant.now(), "fp-2", false, 0, 0, 0, 0, 0, 0, 0, List.of("No evidence files uploaded yet."));
        StructuredResponseParser.ParsedStructuredResult res = parser.parseOrFallback(
                invId, "{broken json not valid", QuestionIntent.GENERAL, freshness);

        assertThat(res.fallbackUsed()).isTrue();
        assertThat(res.structuredResponse().structuredFallbackUsed()).isTrue();
        assertThat(res.structuredResponse().keyFindings()).isEmpty();
        assertThat(res.structuredResponse().dominantClassification()).isEqualTo(EpistemicClassification.UNKNOWN);
    }
}
