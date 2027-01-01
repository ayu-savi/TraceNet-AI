package com.tracenet.service.parser;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventRecordLocatorType;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.evidence.EvidenceFileType;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.function.Consumer;

@Component
public class CsvLogParser implements EvidenceParser {

    public static final String NAME = "CSV_LOG_PARSER";
    public static final String VERSION = "1.0.0";

    private static final List<String> DEFAULT_HEADERS = List.of(
            "timestamp", "event_type", "source_ip", "destination_ip", "username", "hostname", "severity", "message"
    );

    private final ObjectMapper objectMapper;

    public CsvLogParser(ObjectMapper objectMapper) {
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
        return EvidenceFileType.CSV;
    }

    @Override
    public Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber) {
        return parseLineWithHeaders(context, rawLine, lineNumber, DEFAULT_HEADERS);
    }

    @Override
    public ParseStats parseStreaming(
            ParseContext context,
            InputStream inputStream,
            Consumer<ParsedEventRecord> consumer
    ) throws IOException {
        long nonBlank = 0;
        long parsed = 0;
        long failed = 0;
        long headerSkipped = 0;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(inputStream, StandardCharsets.UTF_8), 32 * 1024)) {
            String line;
            long lineNumber = 0;
            List<String> headers = null;

            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.isBlank()) {
                    continue;
                }
                List<String> columns = splitCsvLine(line);
                if (headers == null && looksLikeHeader(columns)) {
                    headers = columns.stream()
                            .map(c -> c.trim().toLowerCase(Locale.ROOT).replace(' ', '_'))
                            .toList();
                    headerSkipped++;
                    continue;
                }
                if (headers == null) {
                    headers = DEFAULT_HEADERS;
                }
                nonBlank++;
                Optional<ParsedEventRecord> record = parseLineWithHeaders(context, line, lineNumber, headers);
                if (record.isPresent()) {
                    parsed++;
                    consumer.accept(record.get());
                } else {
                    failed++;
                }
                if (nonBlank == MALFORMED_THRESHOLD_SAMPLE && failed > nonBlank * MALFORMED_MAX_RATIO) {
                    throw new IllegalArgumentException(
                            "Malformed record threshold exceeded for " + NAME
                                    + ": " + failed + "/" + nonBlank + " initial rows failed parsing"
                    );
                }
            }
        }
        return new ParseStats(nonBlank, parsed, failed, headerSkipped);
    }

    Optional<ParsedEventRecord> parseLineWithHeaders(
            ParseContext context,
            String rawLine,
            long lineNumber,
            List<String> headers
    ) {
        if (rawLine == null || rawLine.isBlank()) {
            return Optional.empty();
        }
        List<String> values = splitCsvLine(rawLine);
        if (values.size() < 2) {
            return Optional.empty();
        }

        Map<String, String> row = new LinkedHashMap<>();
        for (int i = 0; i < headers.size() && i < values.size(); i++) {
            String val = values.get(i).trim();
            if (!val.isEmpty()) {
                row.put(headers.get(i), val);
            }
        }

        String rawTs = firstNonBlank(row, "timestamp", "timestamp_utc", "time", "date", "ts");
        Instant timestampUtc = parseTimestamp(rawTs);
        boolean inferred = timestampUtc == null;
        if (inferred) {
            timestampUtc = Instant.now();
        }

        String eventType = firstNonBlank(row, "event_type", "type", "event");
        if (eventType == null) {
            eventType = "CSV_LOG_ENTRY";
        }
        String sourceIp = firstNonBlank(row, "source_ip", "src_ip", "src");
        String destIp = firstNonBlank(row, "destination_ip", "dst_ip", "dest_ip", "dst");
        String username = firstNonBlank(row, "username", "user", "account");
        String hostname = firstNonBlank(row, "hostname", "host", "computer");
        String domain = firstNonBlank(row, "domain", "fqdn");
        String action = firstNonBlank(row, "action", "operation");
        EventSeverity severity = parseSeverity(firstNonBlank(row, "severity", "level"));
        EventOutcome outcome = parseOutcome(firstNonBlank(row, "outcome", "result", "status"));
        EventCategory category = inferCategory(eventType, sourceIp, destIp, domain);

        String fingerprint = EventFingerprintUtil.compute(
                context.investigationId(),
                context.evidenceSha256(),
                EventRecordLocatorType.LINE_NUMBER,
                lineNumber,
                NAME,
                VERSION
        );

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
                toJson(row)
        ));
    }

    static List<String> splitCsvLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;

        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                if (inQuotes && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    current.append('"');
                    i++;
                } else {
                    inQuotes = !inQuotes;
                }
            } else if (c == ',' && !inQuotes) {
                fields.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        fields.add(current.toString());
        return fields;
    }

    private boolean looksLikeHeader(List<String> columns) {
        if (columns.isEmpty()) {
            return false;
        }
        String joined = String.join(",", columns).toLowerCase(Locale.ROOT);
        return joined.contains("timestamp") || joined.contains("source_ip") || joined.contains("event_type");
    }

    private String firstNonBlank(Map<String, String> row, String... keys) {
        for (String key : keys) {
            String value = row.get(key);
            if (value != null && !value.isBlank()) {
                return value.trim();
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
        }
        try {
            return LocalDateTime.parse(raw, DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"))
                    .toInstant(ZoneOffset.UTC);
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

    private EventCategory inferCategory(String eventType, String srcIp, String dstIp, String domain) {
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
        if (upper.contains("NET") || upper.contains("CONN") || (srcIp != null && dstIp != null)) {
            return EventCategory.NETWORK;
        }
        return EventCategory.SYSTEM;
    }

    private String toJson(Map<String, String> row) {
        try {
            return objectMapper.writeValueAsString(row);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
