package com.tracenet.service.parser;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.evidence.EvidenceFileType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class ForensicLogParsersTest {

    private ObjectMapper objectMapper;
    private ParseContext context;
    private CsvLogParser csvParser;
    private JsonNdjsonLogParser jsonParser;
    private SyslogRfc5424Parser syslogParser;
    private LinuxAuthLogParser authParser;
    private ParserRegistry registry;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        context = new ParseContext(
                UUID.fromString("11111111-1111-1111-1111-111111111111"),
                UUID.fromString("22222222-2222-2222-2222-222222222222"),
                "a".repeat(64)
        );
        csvParser = new CsvLogParser(objectMapper);
        jsonParser = new JsonNdjsonLogParser(objectMapper);
        syslogParser = new SyslogRfc5424Parser(objectMapper);
        authParser = new LinuxAuthLogParser(objectMapper);
        registry = new ParserRegistry(List.of(csvParser, jsonParser, syslogParser, authParser));
    }

    @Test
    @DisplayName("ParserRegistry should resolve all 4 MVP parsers")
    void shouldResolveAllMvpParsers() {
        assertThat(registry.getParser(EvidenceFileType.CSV)).isSameAs(csvParser);
        assertThat(registry.getParser(EvidenceFileType.JSON)).isSameAs(jsonParser);
        assertThat(registry.getParser(EvidenceFileType.SYSLOG)).isSameAs(syslogParser);
        assertThat(registry.getParser(EvidenceFileType.AUTH_LOG)).isSameAs(authParser);
    }

    @Test
    @DisplayName("CsvLogParser should parse headered CSV with quoted values and skip malformed lines")
    void shouldParseCsvAndSkipMalformed() throws Exception {
        String csv = """
                timestamp,event_type,source_ip,destination_ip,username,severity,outcome,message
                2026-12-30T10:00:00Z,AUTH_FAILED,198.51.100.4,10.0.0.5,admin,HIGH,FAILURE,"Failed, bad password"
                malformed_single_column
                """;
        List<ParsedEventRecord> records = csvParser.parseStream(
                context, new ByteArrayInputStream(csv.getBytes(StandardCharsets.UTF_8)));

        assertThat(records).hasSize(1);
        ParsedEventRecord event = records.get(0);
        assertThat(event.eventType()).isEqualTo("AUTH_FAILED");
        assertThat(event.category()).isEqualTo(EventCategory.AUTHENTICATION);
        assertThat(event.severity()).isEqualTo(EventSeverity.HIGH);
        assertThat(event.outcome()).isEqualTo(EventOutcome.FAILURE);
        assertThat(event.sourceIp()).isEqualTo("198.51.100.4");
        assertThat(event.destinationIp()).isEqualTo("10.0.0.5");
        assertThat(event.username()).isEqualTo("admin");
        assertThat(event.eventFingerprint()).hasSize(64);
    }

    @Test
    @DisplayName("JsonNdjsonLogParser should parse valid NDJSON and ignore malformed lines")
    void shouldParseJsonNdjsonAndIgnoreMalformed() {
        String valid = "{\"timestamp\":\"2026-12-30T10:05:00Z\",\"event_type\":\"DNS_QUERY\",\"src_ip\":\"10.0.0.12\",\"domain\":\"c2.example.com\",\"severity\":\"MEDIUM\"}";
        Optional<ParsedEventRecord> parsed = jsonParser.parseLine(context, valid, 1);
        Optional<ParsedEventRecord> bad = jsonParser.parseLine(context, "{not-json", 2);
        Optional<ParsedEventRecord> array = jsonParser.parseLine(context, "[1,2,3]", 3);

        assertThat(parsed).isPresent();
        assertThat(parsed.get().category()).isEqualTo(EventCategory.DNS);
        assertThat(parsed.get().sourceIp()).isEqualTo("10.0.0.12");
        assertThat(parsed.get().domain()).isEqualTo("c2.example.com");
        assertThat(bad).isEmpty();
        assertThat(array).isEmpty();
    }

    @Test
    @DisplayName("SyslogRfc5424Parser should parse RFC 5424 message and derive severity/IPs")
    void shouldParseSyslogRfc5424() {
        String line = "<34>1 2026-12-30T12:14:15Z firewall-01 iptables 4421 NET_DENY - Blocked packet from 203.0.113.9 to 10.1.2.3";
        Optional<ParsedEventRecord> parsed = syslogParser.parseLine(context, line, 1);
        Optional<ParsedEventRecord> invalid = syslogParser.parseLine(context, "plain garbage text", 2);

        assertThat(parsed).isPresent();
        assertThat(parsed.get().hostname()).isEqualTo("firewall-01");
        assertThat(parsed.get().severity()).isEqualTo(EventSeverity.CRITICAL); // pri 34 -> 34 % 8 = 2
        assertThat(parsed.get().sourceIp()).isEqualTo("203.0.113.9");
        assertThat(parsed.get().destinationIp()).isEqualTo("10.1.2.3");
        assertThat(parsed.get().eventType()).isEqualTo("NET_DENY");
        assertThat(invalid).isEmpty();
    }

    @Test
    @DisplayName("LinuxAuthLogParser should parse SSH failure, accepted login, and produce deterministic fingerprint")
    void shouldParseLinuxAuthLogAndDeterministicFingerprint() {
        String failedLine = "Dec 30 14:22:01 bastion-01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 44123 ssh2";
        String acceptedLine = "Dec 30 14:23:10 bastion-01 sshd[1239]: Accepted publickey for alice from 10.0.1.4 port 55110 ssh2";

        Optional<ParsedEventRecord> failed1 = authParser.parseLine(context, failedLine, 1);
        Optional<ParsedEventRecord> failed2 = authParser.parseLine(context, failedLine, 1);
        Optional<ParsedEventRecord> accepted = authParser.parseLine(context, acceptedLine, 2);
        Optional<ParsedEventRecord> invalid = authParser.parseLine(context, "corrupted auth line", 3);

        assertThat(failed1).isPresent();
        assertThat(failed1.get().eventType()).isEqualTo("AUTH_FAILED");
        assertThat(failed1.get().severity()).isEqualTo(EventSeverity.HIGH);
        assertThat(failed1.get().outcome()).isEqualTo(EventOutcome.FAILURE);
        assertThat(failed1.get().username()).isEqualTo("admin");
        assertThat(failed1.get().sourceIp()).isEqualTo("203.0.113.5");
        assertThat(failed1.get().timestampInferred()).isTrue();
        assertThat(failed1.get().eventFingerprint()).isEqualTo(failed2.get().eventFingerprint());

        assertThat(accepted).isPresent();
        assertThat(accepted.get().eventType()).isEqualTo("AUTH_SUCCESS");
        assertThat(accepted.get().outcome()).isEqualTo(EventOutcome.SUCCESS);
        assertThat(accepted.get().eventFingerprint()).isNotEqualTo(failed1.get().eventFingerprint());

        assertThat(invalid).isEmpty();
    }
}
