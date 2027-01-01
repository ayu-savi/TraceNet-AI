package com.tracenet.service.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.*;
import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.ai.QuestionIntent;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.*;

/**
 * Safely parses structured JSON output from an LLM while validating epistemic enum values,
 * handling malformed payloads gracefully, and stripping any unverified/foreign citations.
 */
@Component
public class StructuredResponseParser {

    private final ObjectMapper objectMapper;
    private final CitationValidator citationValidator;

    public StructuredResponseParser(ObjectMapper objectMapper, CitationValidator citationValidator) {
        this.objectMapper = objectMapper;
        this.citationValidator = citationValidator;
    }

    public record ParsedStructuredResult(
            String sanitizedAnswerText,
            StructuredAiResponseDto structuredResponse,
            List<CitationValidator.VerifiedCitation> verifiedCitations,
            int unverifiedStripped,
            boolean fallbackUsed
    ) {}

    public ParsedStructuredResult parseOrFallback(
            UUID investigationId,
            String rawModelOutput,
            QuestionIntent intent,
            ContextFreshnessDto freshness
    ) {
        String safeRaw = rawModelOutput != null ? rawModelOutput.trim() : "";
        String candidateJson = extractJsonObject(safeRaw);

        if (candidateJson != null) {
            try {
                JsonNode root = objectMapper.readTree(candidateJson);
                if (root.isObject() && root.has("mainAnswer")) {
                    String mainAnswerRaw = root.path("mainAnswer").asText("");
                    CitationValidator.ValidationResult answerValidation =
                            citationValidator.validateAndStrip(investigationId, mainAnswerRaw);

                    int totalStripped = answerValidation.unverifiedStripped();
                    Map<String, CitationValidator.VerifiedCitation> allVerified = new LinkedHashMap<>();
                    answerValidation.verifiedCitations().forEach(c -> allVerified.put(c.type() + ":" + c.id(), c));

                    List<AiFindingDto> findings = new ArrayList<>();
                    JsonNode findingsNode = root.path("keyFindings");
                    if (findingsNode.isArray()) {
                        int idx = 1;
                        for (JsonNode f : findingsNode) {
                            String title = f.path("title").asText("").trim();
                            String expl = f.path("explanation").asText("").trim();
                            if (title.isEmpty() || expl.isEmpty()) continue;
                            CitationValidator.ValidationResult fVal =
                                    citationValidator.validateAndStrip(investigationId, expl);
                            totalStripped += fVal.unverifiedStripped();
                            fVal.verifiedCitations().forEach(c -> allVerified.put(c.type() + ":" + c.id(), c));

                            EpistemicClassification cls = parseClassification(f.path("epistemicClassification").asText(null));
                            List<StructuredCitationDto> refs = toCitationDtos(fVal.verifiedCitations());
                            findings.add(new AiFindingDto(
                                    "F-" + idx++,
                                    title,
                                    fVal.sanitizedContent(),
                                    cls,
                                    refs,
                                    List.of(),
                                    f.path("confidenceExplanation").asText(null),
                                    f.path("timeRange").asText(null),
                                    f.path("recommendedAction").asText(null)
                            ));
                        }
                    }

                    List<String> inferences = readStringArray(root.path("analyticalInferences"));
                    List<String> hypotheses = readStringArray(root.path("unverifiedHypotheses"));
                    List<String> uncertainties = readStringArray(root.path("uncertaintiesAndLimitations"));
                    EpistemicClassification dominant = parseClassification(root.path("dominantClassification").asText(null));
                    String concise = root.path("conciseExplanation").asText(null);
                    String confNote = root.path("confidenceExplanation").asText("Confidence reflects grounded database context; verify raw evidence.");

                    List<StructuredCitationDto> allDtos = toCitationDtos(new ArrayList<>(allVerified.values()));
                    List<StructuredCitationDto> evidenceRefs = allDtos.stream()
                            .filter(c -> c.originClassification() == EpistemicClassification.OBSERVED).toList();
                    List<StructuredCitationDto> extRefs = allDtos.stream()
                            .filter(c -> c.originClassification() == EpistemicClassification.EXTERNAL_INTELLIGENCE).toList();

                    StructuredAiResponseDto dto = new StructuredAiResponseDto(
                            intent,
                            dominant,
                            answerValidation.sanitizedContent(),
                            concise,
                            findings,
                            evidenceRefs,
                            extRefs,
                            inferences,
                            hypotheses,
                            uncertainties,
                            List.of(),
                            List.of(),
                            confNote,
                            freshness,
                            false
                    );

                    return new ParsedStructuredResult(
                            answerValidation.sanitizedContent(),
                            dto,
                            new ArrayList<>(allVerified.values()),
                            totalStripped,
                            false
                    );
                }
            } catch (Exception ignored) {
                // Fall through to safe plain-text fallback without fabricating structured findings
            }
        }

        CitationValidator.ValidationResult plainValidation =
                citationValidator.validateAndStrip(investigationId, safeRaw);
        List<StructuredCitationDto> allDtos = toCitationDtos(plainValidation.verifiedCitations());
        List<StructuredCitationDto> evidenceRefs = allDtos.stream()
                .filter(c -> c.originClassification() == EpistemicClassification.OBSERVED).toList();
        List<StructuredCitationDto> extRefs = allDtos.stream()
                .filter(c -> c.originClassification() == EpistemicClassification.EXTERNAL_INTELLIGENCE).toList();

        EpistemicClassification fallbackClass = !evidenceRefs.isEmpty()
                ? EpistemicClassification.OBSERVED
                : !extRefs.isEmpty()
                ? EpistemicClassification.EXTERNAL_INTELLIGENCE
                : EpistemicClassification.UNKNOWN;

        StructuredAiResponseDto fallbackDto = new StructuredAiResponseDto(
                intent,
                fallbackClass,
                plainValidation.sanitizedContent(),
                "Response returned in unstructured fallback mode; citations were validated against active investigation records.",
                List.of(),
                evidenceRefs,
                extRefs,
                List.of(),
                List.of(),
                freshness != null ? freshness.missingContextNotes() : List.of(),
                List.of(),
                List.of(),
                "Unstructured response fallback — no structured findings fabricated.",
                freshness,
                true
        );

        return new ParsedStructuredResult(
                plainValidation.sanitizedContent(),
                fallbackDto,
                plainValidation.verifiedCitations(),
                plainValidation.unverifiedStripped(),
                true
        );
    }

    private String extractJsonObject(String raw) {
        if (!StringUtils.hasText(raw)) return null;
        String trimmed = raw.trim();
        if (trimmed.startsWith("```")) {
            int firstNewline = trimmed.indexOf('\n');
            int lastFence = trimmed.lastIndexOf("```");
            if (firstNewline > 0 && lastFence > firstNewline) {
                trimmed = trimmed.substring(firstNewline + 1, lastFence).trim();
            }
        }
        int start = trimmed.indexOf('{');
        int end = trimmed.lastIndexOf('}');
        if (start >= 0 && end > start) {
            return trimmed.substring(start, end + 1);
        }
        return null;
    }

    private EpistemicClassification parseClassification(String raw) {
        if (!StringUtils.hasText(raw)) return EpistemicClassification.UNKNOWN;
        try {
            return EpistemicClassification.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return EpistemicClassification.UNKNOWN;
        }
    }

    private List<String> readStringArray(JsonNode node) {
        if (node == null || !node.isArray()) return List.of();
        List<String> out = new ArrayList<>();
        node.forEach(item -> {
            if (item.isTextual() && StringUtils.hasText(item.asText())) {
                out.add(item.asText().trim());
            }
        });
        return out;
    }

    private List<StructuredCitationDto> toCitationDtos(List<CitationValidator.VerifiedCitation> verified) {
        return verified.stream()
                .map(c -> new StructuredCitationDto(
                        c.type(),
                        c.id().toString(),
                        c.label(),
                        c.originClassification(),
                        c.evidenceFileName(),
                        c.providerName(),
                        c.timestampUtc(),
                        "event".equals(c.type()) || "evidence".equals(c.type())
                ))
                .toList();
    }
}
