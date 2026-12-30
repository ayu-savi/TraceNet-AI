package com.tracenet.service.parser;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventRecordLocatorType;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.evidence.EvidenceFileType;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

@Component
public class JsonNdjsonLogParser implements EvidenceParser {

    public static final String NAME = "JSON_NDJSON_PARSER";
    public static final String VERSION = "1.0.0";

    private final ObjectMapper objectMapper;

    public JsonNdjsonLogParser(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public String parserName() {
        return NAME;
    }

    @Override
    public String parserVersion() {
        return VERSION;
    }

    @Override
    public EvidenceFileType supportedType() {
        return EvidenceFileType.JSON;
    }

    @Override
    public Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber) {
        if (rawLine == null || rawLine.isBlank()) {
            return Optional.empty();
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(rawLine);
        } catch (Exception ex) {
            return Optional.empty();
        }
        if (root == null || !root.isObject()) {
            return Optional.empty();
        }

        String rawTs = firstText(root, "@timestamp", "timestamp", "timestamp_utc", "ts", "time");
        Instant timestampUtc = parseTimestamp(rawTs);
        boolean inferred = timestampUtc == null;
        if (inferred) {
            timestampUtc = Instant.now();
        }

        String eventType = firstText(root, "event_type", "eventType", "type", "event");
        if (eventType == null) {
            eventType = "JSON_LOG_ENTRY";
        }
        String sourceIp = firstText(root, "source_ip", "sourceIp", "src_ip", "srcIp", "client_ip");
        String destIp = firstText(root, "destination_ip", "destinationIp", "dst_ip", "dstIp", "dest_ip");
        String username = firstText(root, "username", "user", "account", "principal");
        String hostname = firstText(root, "hostname", "host", "computer", "node");
        String domain = firstText(root, "domain", "fqdn", "query_domain");
        String action = firstText(root, "action", "operation", "method");
        EventSeverity severity = parseSeverity(firstText(root, "severity", "level", "prio"));
        EventOutcome outcome = parseOutcome(firstText(root, "outcome", "result", "status"));
        EventCategory category = inferCategory(firstText(root, "category"), eventType, domain);

        String fingerprint = EventFingerprintUtil.compute(
                context.investigationId(),
                context.evidenceSha256(),
                EventRecordLocatorType.LINE_NUMBER,
                lineNumber,
                NAME,
                VERSION
        );

        String attributesJson;
        try {
            Map<String, Object> map = objectMapper.convertValue(root, new TypeReference<>() {});
            attributesJson = objectMapper.writeValueAsString(map);
        } catch (Exception ex) {
            attributesJson = "{}";
        }

        return Optional.of(new ParsedEventRecord(
                EventRecordLocatorType.LINE_NUMBER,
                lineNumber,
                NAME,
                VERSION,
                fingerprint,
                timestampUtc,
                rawTs,
                inferred,
                eventType.toUpperCase(Locale.ROOT),
                category,
                severity,
                sourceIp,
                destIp,
                username,
                hostname,
                domain,
                action != null ? action.toUpperCase(Locale.ROOT) : null,
                outcome,
                rawLine,
                attributesJson
        ));
    }

    private String firstText(JsonNode node, String... fieldNames) {
        for (String name : fieldNames) {
            JsonNode child = node.get(name);
            if (child != null && !child.isNull()) {
                String text = child.isTextual() ? child.asText() : child.toString();
                if (!text.isBlank()) {
                    return text.trim();
                }
            }
        }
        return null;
    }

    private Instant parseTimestamp(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(raw);
        } catch (DateTimeParseException ignored) {
        }
        try {
            return OffsetDateTime.parse(raw).toInstant();
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    private EventSeverity parseSeverity(String raw) {
        if (raw == null) {
            return EventSeverity.INFORMATIONAL;
        }
        return switch (raw.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "CRIT", "FATAL" -> EventSeverity.CRITICAL;
            case "HIGH", "ERROR", "ERR" -> EventSeverity.HIGH;
            case "MEDIUM", "WARN", "WARNING" -> EventSeverity.MEDIUM;
            case "LOW", "NOTICE" -> EventSeverity.LOW;
            default -> EventSeverity.INFORMATIONAL;
        };
    }

    private EventOutcome parseOutcome(String raw) {
        if (raw == null) {
            return EventOutcome.UNKNOWN;
        }
        return switch (raw.toUpperCase(Locale.ROOT)) {
            case "SUCCESS", "OK", "ALLOWED", "ACCEPTED" -> EventOutcome.SUCCESS;
            case "FAILURE", "FAILED", "FAIL", "ERROR" -> EventOutcome.FAILURE;
            case "BLOCKED", "DENY", "DENIED", "DROPPED" -> EventOutcome.BLOCKED;
            default -> EventOutcome.UNKNOWN;
        };
    }

    private EventCategory inferCategory(String explicit, String eventType, String domain) {
        if (explicit != null) {
            try {
                return EventCategory.valueOf(explicit.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
            }
        }
        String upper = eventType.toUpperCase(Locale.ROOT);
        if (upper.contains("AUTH") || upper.contains("LOGIN") || upper.contains("SSH") || upper.contains("SUDO")) {
            return EventCategory.AUTHENTICATION;
        }
        if (upper.contains("DNS") || domain != null) {
            return EventCategory.DNS;
        }
        if (upper.contains("HTTP") || upper.contains("WEB")) {
            return EventCategory.WEB;
        }
        if (upper.contains("NET") || upper.contains("CONN")) {
            return EventCategory.NETWORK;
        }
        return EventCategory.SYSTEM;
    }
}
