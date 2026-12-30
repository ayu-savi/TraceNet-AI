package com.tracenet.service.parser;

import com.fasterxml.jackson.core.JsonProcessingException;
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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class SyslogRfc5424Parser implements EvidenceParser {

    public static final String NAME = "SYSLOG_RFC5424_PARSER";
    public static final String VERSION = "1.0.0";

    private static final Pattern RFC5424_PATTERN = Pattern.compile(
            "^<(?<pri>\\d{1,3})>(?<version>\\d+)\\s+(?<ts>\\S+)\\s+(?<host>\\S+)\\s+(?<app>\\S+)\\s+(?<proc>\\S+)\\s+(?<msgid>\\S+)\\s+(?<sd>-|\\[(?:[^\\]])+\\](?:\\[(?:[^\\]])+\\])*)(?:\\s+(?<msg>.*))?$"
    );
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");

    private final ObjectMapper objectMapper;

    public SyslogRfc5424Parser(ObjectMapper objectMapper) {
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
        return EvidenceFileType.SYSLOG;
    }

    @Override
    public Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber) {
        if (rawLine == null || rawLine.isBlank()) {
            return Optional.empty();
        }
        Matcher matcher = RFC5424_PATTERN.matcher(rawLine.trim());
        if (!matcher.matches()) {
            return Optional.empty();
        }

        int priority = Integer.parseInt(matcher.group("pri"));
        int facility = priority / 8;
        int syslogSeverity = priority % 8;

        String rawTs = matcher.group("ts");
        Instant timestampUtc = parseTimestamp(rawTs);
        boolean inferred = timestampUtc == null;
        if (inferred) {
            timestampUtc = Instant.now();
        }

        String host = nilAsNull(matcher.group("host"));
        String appName = nilAsNull(matcher.group("app"));
        String procId = nilAsNull(matcher.group("proc"));
        String msgId = nilAsNull(matcher.group("msgid"));
        String structuredData = nilAsNull(matcher.group("sd"));
        String message = matcher.group("msg") != null ? matcher.group("msg").trim() : "";

        Matcher ipMatcher = IPV4_PATTERN.matcher(message);
        String sourceIp = ipMatcher.find() ? ipMatcher.group(1) : null;
        String destIp = ipMatcher.find() ? ipMatcher.group(1) : null;

        EventSeverity severity = mapSyslogSeverity(syslogSeverity);
        EventCategory category = inferCategory(appName, message);
        String eventType = msgId != null ? msgId.toUpperCase() : "SYSLOG_MESSAGE";

        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("facility", facility);
        attrs.put("syslogSeverity", syslogSeverity);
        attrs.put("version", matcher.group("version"));
        if (appName != null) attrs.put("appName", appName);
        if (procId != null) attrs.put("procId", procId);
        if (msgId != null) attrs.put("msgId", msgId);
        if (structuredData != null) attrs.put("structuredData", structuredData);
        if (!message.isEmpty()) attrs.put("message", message);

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
                "-".equals(rawTs) ? null : rawTs,
                inferred,
                eventType,
                category,
                severity,
                sourceIp,
                destIp,
                null,
                host,
                null,
                null,
                EventOutcome.UNKNOWN,
                rawLine,
                toJson(attrs)
        ));
    }

    private String nilAsNull(String value) {
        return value == null || "-".equals(value) ? null : value;
    }

    private Instant parseTimestamp(String raw) {
        if (raw == null || "-".equals(raw)) {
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

    private EventSeverity mapSyslogSeverity(int sev) {
        return switch (sev) {
            case 0, 1, 2 -> EventSeverity.CRITICAL;
            case 3 -> EventSeverity.HIGH;
            case 4 -> EventSeverity.MEDIUM;
            case 5 -> EventSeverity.LOW;
            default -> EventSeverity.INFORMATIONAL;
        };
    }

    private EventCategory inferCategory(String appName, String message) {
        String combined = ((appName != null ? appName : "") + " " + message).toLowerCase();
        if (combined.contains("ssh") || combined.contains("pam") || combined.contains("auth") || combined.contains("sudo")) {
            return EventCategory.AUTHENTICATION;
        }
        if (combined.contains("dns") || combined.contains("named")) {
            return EventCategory.DNS;
        }
        if (combined.contains("firewall") || combined.contains("iptables") || combined.contains("tcp") || combined.contains("udp")) {
            return EventCategory.NETWORK;
        }
        return EventCategory.SYSTEM;
    }

    private String toJson(Map<String, Object> attrs) {
        try {
            return objectMapper.writeValueAsString(attrs);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
