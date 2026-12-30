package com.tracenet.service.analysis;

import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.EventEntityRole;
import com.tracenet.domain.event.ForensicEvent;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class EntityExtractor {

    public record ExtractedEntity(
            EntityType entityType,
            String normalizedValue,
            String displayName,
            EventEntityRole role
    ) {}

    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\\b([A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,})\\b");
    private static final Pattern URL_PATTERN = Pattern.compile("\\b((?:https?|hxxps?)://[^\\s\"'<>]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern HEX_HASH_PATTERN = Pattern.compile("\\b([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\\b");

    private final EntityNormalizer normalizer;

    public EntityExtractor(EntityNormalizer normalizer) {
        this.normalizer = normalizer;
    }

    public List<ExtractedEntity> extract(ForensicEvent event) {
        if (event == null) {
            return List.of();
        }
        Map<String, ExtractedEntity> unique = new LinkedHashMap<>();
        Set<String> structuredValues = new HashSet<>();

        addStructured(unique, structuredValues, EntityType.IP_ADDRESS, event.getSourceIp(), EventEntityRole.SOURCE);
        addStructured(unique, structuredValues, EntityType.IP_ADDRESS, event.getDestinationIp(), EventEntityRole.DESTINATION);
        addStructured(unique, structuredValues, EntityType.USER_ACCOUNT, event.getUsername(), EventEntityRole.ACTOR);
        addStructured(unique, structuredValues, EntityType.HOSTNAME, event.getHostname(), EventEntityRole.TARGET);
        addStructured(unique, structuredValues, EntityType.DOMAIN, event.getDomain(), EventEntityRole.DESTINATION);

        String payload = event.getRawPayload();
        if (payload != null && !payload.isBlank()) {
            extractRegex(payload, IPV4_PATTERN, EntityType.IP_ADDRESS, EventEntityRole.MENTIONED, unique, structuredValues);
            extractRegex(payload, EMAIL_PATTERN, EntityType.EMAIL_ADDRESS, EventEntityRole.MENTIONED, unique, structuredValues);
            extractRegex(payload, URL_PATTERN, EntityType.URL, EventEntityRole.MENTIONED, unique, structuredValues);
            extractRegex(payload, HEX_HASH_PATTERN, EntityType.FILE_HASH, EventEntityRole.SUBJECT, unique, structuredValues);
        }

        return new ArrayList<>(unique.values());
    }

    private void addStructured(
            Map<String, ExtractedEntity> unique,
            Set<String> structuredValues,
            EntityType type,
            String rawValue,
            EventEntityRole role
    ) {
        String normalized = normalizer.normalize(type, rawValue);
        if (normalized == null) {
            return;
        }
        structuredValues.add(type.name() + "|" + normalized);
        String key = type.name() + "|" + normalized + "|" + role.name();
        unique.putIfAbsent(key, new ExtractedEntity(type, normalized, rawValue.trim(), role));
    }

    private void extractRegex(
            String payload,
            Pattern pattern,
            EntityType type,
            EventEntityRole role,
            Map<String, ExtractedEntity> unique,
            Set<String> structuredValues
    ) {
        Matcher matcher = pattern.matcher(payload);
        while (matcher.find()) {
            String raw = matcher.group(1);
            String normalized = normalizer.normalize(type, raw);
            if (normalized == null) {
                continue;
            }
            if (structuredValues.contains(type.name() + "|" + normalized)) {
                continue;
            }
            String key = type.name() + "|" + normalized + "|" + role.name();
            unique.putIfAbsent(key, new ExtractedEntity(type, normalized, raw.trim(), role));
        }
    }
}
