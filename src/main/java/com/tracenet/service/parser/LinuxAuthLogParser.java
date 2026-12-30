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
import java.time.LocalDateTime;
import java.time.Year;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class LinuxAuthLogParser implements EvidenceParser {

    public static final String NAME = "LINUX_AUTH_LOG_PARSER";
    public static final String VERSION = "1.0.0";

    private static final Pattern AUTH_LINE_PATTERN = Pattern.compile(
            "^(?<ts>[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})\\s+(?<host>\\S+)\\s+(?<proc>[\\w\\-./]+)(?:\\[(?<pid>\\d+)\\])?:\\s+(?<msg>.+)$"
    );
    private static final Pattern SSH_FAILED = Pattern.compile(
            "Failed\\s+(?<method>\\S+)\\s+for\\s+(?:(?<invalid>invalid user)\\s+)?(?<user>\\S+)\\s+from\\s+(?<ip>\\S+)(?:\\s+port\\s+(?<port>\\d+))?"
    );
    private static final Pattern SSH_ACCEPTED = Pattern.compile(
            "Accepted\\s+(?<method>\\S+)\\s+for\\s+(?<user>\\S+)\\s+from\\s+(?<ip>\\S+)(?:\\s+port\\s+(?<port>\\d+))?"
    );
    private static final Pattern SSH_INVALID_USER = Pattern.compile(
            "Invalid user\\s+(?<user>\\S+)\\s+from\\s+(?<ip>\\S+)(?:\\s+port\\s+(?<port>\\d+))?"
    );
    private static final Pattern SUDO_CMD = Pattern.compile(
            "^(?<user>\\S+)\\s+:.*USER=(?<targetUser>\\S+)\\s+;\\s*COMMAND=(?<command>.+)$"
    );
    private static final Pattern PAM_SESSION = Pattern.compile(
            "session\\s+(?<state>opened|closed)\\s+for\\s+user\\s+(?<user>[\\w\\-.]+)"
    );

    private static final DateTimeFormatter BSD_TS_FORMAT =
            DateTimeFormatter.ofPattern("yyyy MMM d HH:mm:ss", Locale.ENGLISH);

    private final ObjectMapper objectMapper;

    public LinuxAuthLogParser(ObjectMapper objectMapper) {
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
        return EvidenceFileType.AUTH_LOG;
    }

    @Override
    public Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber) {
        if (rawLine == null || rawLine.isBlank()) {
            return Optional.empty();
        }
        Matcher base = AUTH_LINE_PATTERN.matcher(rawLine.trim());
        if (!base.matches()) {
            return Optional.empty();
        }

        String rawTs = base.group("ts").replaceAll("\\s+", " ");
        String host = base.group("host");
        String proc = base.group("proc");
        String pid = base.group("pid");
        String message = base.group("msg").trim();

        Instant timestampUtc = parseBsdTimestamp(rawTs);
        boolean inferred = true; // BSD auth.log format omits year

        String eventType = "AUTH_EVENT";
        EventOutcome outcome = EventOutcome.UNKNOWN;
        EventSeverity severity = EventSeverity.INFORMATIONAL;
        String action = "AUTH";
        String sourceIp = null;
        String username = null;

        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("process", proc);
        if (pid != null) attrs.put("pid", pid);

        Matcher m;
        if ((m = SSH_FAILED.matcher(message)).find()) {
            eventType = "AUTH_FAILED";
            action = "LOGIN";
            outcome = EventOutcome.FAILURE;
            severity = m.group("invalid") != null ? EventSeverity.HIGH : EventSeverity.MEDIUM;
            username = m.group("user");
            sourceIp = m.group("ip");
            attrs.put("authMethod", m.group("method"));
            if (m.group("port") != null) attrs.put("sourcePort", Integer.parseInt(m.group("port")));
            if (m.group("invalid") != null) attrs.put("invalidUser", true);
        } else if ((m = SSH_ACCEPTED.matcher(message)).find()) {
            eventType = "AUTH_SUCCESS";
            action = "LOGIN";
            outcome = EventOutcome.SUCCESS;
            severity = EventSeverity.INFORMATIONAL;
            username = m.group("user");
            sourceIp = m.group("ip");
            attrs.put("authMethod", m.group("method"));
            if (m.group("port") != null) attrs.put("sourcePort", Integer.parseInt(m.group("port")));
        } else if ((m = SSH_INVALID_USER.matcher(message)).find()) {
            eventType = "INVALID_USER";
            action = "LOGIN";
            outcome = EventOutcome.FAILURE;
            severity = EventSeverity.MEDIUM;
            username = m.group("user");
            sourceIp = m.group("ip");
            if (m.group("port") != null) attrs.put("sourcePort", Integer.parseInt(m.group("port")));
        } else if ((m = SUDO_CMD.matcher(message)).find()) {
            eventType = "PRIVILEGE_ESCALATION";
            action = "EXECUTE";
            outcome = EventOutcome.SUCCESS;
            severity = EventSeverity.MEDIUM;
            username = m.group("user");
            attrs.put("targetUser", m.group("targetUser"));
            attrs.put("command", m.group("command").trim());
        } else if ((m = PAM_SESSION.matcher(message)).find()) {
            boolean opened = "opened".equals(m.group("state"));
            eventType = opened ? "SESSION_OPENED" : "SESSION_CLOSED";
            action = opened ? "SESSION_START" : "SESSION_END";
            outcome = EventOutcome.SUCCESS;
            username = m.group("user");
        } else {
            attrs.put("message", message);
        }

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
                eventType,
                EventCategory.AUTHENTICATION,
                severity,
                sourceIp,
                null,
                username,
                host,
                null,
                action,
                outcome,
                rawLine,
                toJson(attrs)
        ));
    }

    private Instant parseBsdTimestamp(String rawTs) {
        int currentYear = Year.now(ZoneOffset.UTC).getValue();
        try {
            return LocalDateTime.parse(currentYear + " " + rawTs, BSD_TS_FORMAT)
                    .toInstant(ZoneOffset.UTC);
        } catch (DateTimeParseException ex) {
            return Instant.now();
        }
    }

    private String toJson(Map<String, Object> attrs) {
        try {
            return objectMapper.writeValueAsString(attrs);
        } catch (JsonProcessingException ex) {
            return "{}";
        }
    }
}
