package com.tracenet.service.ai;

import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CitationValidator {

    public record VerifiedCitation(String type, UUID id, String label) {}

    public record ValidationResult(
            String sanitizedContent,
            List<VerifiedCitation> verifiedCitations,
            int unverifiedStripped
    ) {}

    private static final Pattern TAGGED_CITATION = Pattern.compile(
            "\\[(?<type>event|entity|alert):(?<id>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\\]"
    );

    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final AlertRepository alertRepository;

    public CitationValidator(
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            AlertRepository alertRepository
    ) {
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.alertRepository = alertRepository;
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
            Optional<String> label = lookupLabel(investigationId, type, uuid);

            if (label.isPresent()) {
                verifiedMap.putIfAbsent(type + ":" + uuid, new VerifiedCitation(type, uuid, label.get()));
                matcher.appendReplacement(sanitized, Matcher.quoteReplacement(matcher.group(0)));
            } else {
                stripped++;
                matcher.appendReplacement(sanitized, "[unverified citation removed]");
            }
        }
        matcher.appendTail(sanitized);

        return new ValidationResult(sanitized.toString(), new ArrayList<>(verifiedMap.values()), stripped);
    }

    private Optional<String> lookupLabel(UUID investigationId, String type, UUID id) {
        return switch (type) {
            case "event" -> eventRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ForensicEvent::getEventType);
            case "entity" -> entityRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(ForensicEntity::getDisplayName);
            case "alert" -> alertRepository.findByIdAndInvestigationId(id, investigationId)
                    .map(Alert::getTitle);
            default -> Optional.empty();
        };
    }
}
