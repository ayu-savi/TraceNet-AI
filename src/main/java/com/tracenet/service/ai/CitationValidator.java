package com.tracenet.service.ai;

import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.threatintel.ThreatIndicator;
import com.tracenet.domain.threatintel.ThreatIndicatorRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CitationValidator {

    public record VerifiedCitation(
            String type,
            UUID id,
            String label,
            EpistemicClassification originClassification,
            String evidenceFileName,
            String providerName,
            Instant timestampUtc
    ) {
        public VerifiedCitation(String type, UUID id, String label) {
            this(type, id, label, defaultOriginFor(type), null, null, null);
        }

        private static EpistemicClassification defaultOriginFor(String type) {
            return switch (type) {
                case "indicator" -> EpistemicClassification.EXTERNAL_INTELLIGENCE;
                case "alert" -> EpistemicClassification.ANALYTICAL_INFERENCE;
                case "path" -> EpistemicClassification.ANALYTICAL_INFERENCE;
                default -> EpistemicClassification.OBSERVED;
            };
        }
    }

    public record ValidationResult(
            String sanitizedContent,
            List<VerifiedCitation> verifiedCitations,
            int unverifiedStripped
    ) {}

    private static final Pattern TAGGED_CITATION = Pattern.compile(
            "\\[(?<type>event|entity|alert|evidence|indicator):(?<id>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\\]"
    );

    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final AlertRepository alertRepository;
    private EvidenceRepository evidenceRepository;
    private ThreatIndicatorRepository indicatorRepository;

    public CitationValidator(
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            AlertRepository alertRepository
    ) {
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.alertRepository = alertRepository;
    }

    @Autowired(required = false)
    public void setExtendedRepositories(
            EvidenceRepository evidenceRepository,
            ThreatIndicatorRepository indicatorRepository
    ) {
        this.evidenceRepository = evidenceRepository;
        this.indicatorRepository = indicatorRepository;
    }

    public ValidationResult validateAndStrip(UUID investigationId, String content) {
        if (content == null || content.isBlank()) {
            return new ValidationResult("", List.of(), 0);
        }

        Matcher matcher = TAGGED_CITATION.matcher(content);
        StringBuilder sanitized = new StringBuilder();
        Map<String, VerifiedCitation> verifiedMap = new LinkedHashMap<>();
        int stripped = 0;

        while (matcher.find()) {
            String type = matcher.group("type").toLowerCase(Locale.ROOT);
            UUID uuid = UUID.fromString(matcher.group("id"));
            Optional<VerifiedCitation> verified = lookupCitation(investigationId, type, uuid);

            if (verified.isPresent()) {
                verifiedMap.putIfAbsent(type + ":" + uuid, verified.get());
                matcher.appendReplacement(sanitized, Matcher.quoteReplacement(matcher.group(0)));
            } else {
                stripped++;
                matcher.appendReplacement(sanitized, "[unverified citation removed]");
            }
        }
        matcher.appendTail(sanitized);

        return new ValidationResult(sanitized.toString(), new ArrayList<>(verifiedMap.values()), stripped);
    }

    public Optional<VerifiedCitation> lookupCitation(UUID investigationId, String type, UUID id) {
        if (investigationId == null || type == null || id == null) {
            return Optional.empty();
        }
        return switch (type.toLowerCase(Locale.ROOT)) {
            case "event" -> eventRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ev -> new VerifiedCitation(
                            "event",
                            id,
                            ev.getEventType(),
                            EpistemicClassification.OBSERVED,
                            null,
                            null,
                            ev.getTimestampUtc()
                    ));
            case "entity" -> entityRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ent -> new VerifiedCitation(
                            "entity",
                            id,
                            ent.getDisplayName(),
                            EpistemicClassification.OBSERVED,
                            null,
                            null,
                            ent.getLastSeenUtc()
                    ));
            case "alert" -> alertRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(alert -> new VerifiedCitation(
                            "alert",
                            id,
                            alert.getTitle(),
                            EpistemicClassification.ANALYTICAL_INFERENCE,
                            null,
                            null,
                            alert.getCreatedAt()
                    ));
            case "evidence" -> evidenceRepository == null ? Optional.empty()
                    : evidenceRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ev -> new VerifiedCitation(
                            "evidence",
                            id,
                            ev.getFileName(),
                            EpistemicClassification.OBSERVED,
                            ev.getFileName(),
                            null,
                            ev.getUploadedAt()
                    ));
            case "indicator" -> indicatorRepository == null ? Optional.empty()
                    : indicatorRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ind -> new VerifiedCitation(
                            "indicator",
                            id,
                            ind.getNormalizedValue(),
                            EpistemicClassification.EXTERNAL_INTELLIGENCE,
                            null,
                            null,
                            ind.getLastEnrichedAt()
                    ));
            default -> Optional.empty();
        };
    }
}
