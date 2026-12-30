package com.tracenet.domain.event;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "events",
    uniqueConstraints = {
        @UniqueConstraint(
            name = "idx_events_unique_source_parser",
            columnNames = {
                "investigation_id",
                "evidence_id",
                "raw_record_locator_type",
                "raw_record_locator_value",
                "parser_name",
                "parser_version"
            }
        ),
        @UniqueConstraint(name = "idx_events_fingerprint", columnNames = {"event_fingerprint"})
    }
)
public class ForensicEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "evidence_id", nullable = false)
    private UUID evidenceId;

    @Enumerated(EnumType.STRING)
    @Column(name = "raw_record_locator_type", nullable = false, length = 30)
    private EventRecordLocatorType rawRecordLocatorType = EventRecordLocatorType.LINE_NUMBER;

    @Column(name = "raw_record_locator_value", nullable = false)
    private long rawRecordLocatorValue;

    @Column(name = "raw_record_number", nullable = false)
    private long rawRecordNumber;

    @Column(name = "parser_name", nullable = false, length = 100)
    private String parserName;

    @Column(name = "parser_version", nullable = false, length = 30)
    private String parserVersion;

    @Column(name = "event_fingerprint", nullable = false, length = 64, columnDefinition = "CHAR(64)")
    private String eventFingerprint;

    @Column(name = "timestamp_utc", nullable = false)
    private Instant timestampUtc;

    @Column(name = "timestamp_original", length = 100)
    private String timestampOriginal;

    @Column(name = "timestamp_inferred", nullable = false)
    private boolean timestampInferred = false;

    @Column(name = "event_type", nullable = false, length = 100)
    private String eventType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 50)
    private EventCategory category;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private EventSeverity severity = EventSeverity.INFORMATIONAL;

    @Column(name = "source_ip", length = 45)
    private String sourceIp;

    @Column(name = "destination_ip", length = 45)
    private String destinationIp;

    @Column(length = 100)
    private String username;

    @Column(length = 255)
    private String hostname;

    @Column(length = 255)
    private String domain;

    @Column(length = 50)
    private String action;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private EventOutcome outcome = EventOutcome.UNKNOWN;

    @Column(name = "raw_payload", nullable = false, columnDefinition = "TEXT")
    private String rawPayload;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "parsed_attributes", nullable = false)
    private String parsedAttributes = "{}";

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public ForensicEvent() {}

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public UUID getEvidenceId() { return evidenceId; }
    public void setEvidenceId(UUID evidenceId) { this.evidenceId = evidenceId; }

    public EventRecordLocatorType getRawRecordLocatorType() { return rawRecordLocatorType; }
    public void setRawRecordLocatorType(EventRecordLocatorType rawRecordLocatorType) {
        this.rawRecordLocatorType = rawRecordLocatorType;
    }

    public long getRawRecordLocatorValue() { return rawRecordLocatorValue; }
    public void setRawRecordLocatorValue(long rawRecordLocatorValue) {
        this.rawRecordLocatorValue = rawRecordLocatorValue;
    }

    public long getRawRecordNumber() { return rawRecordNumber; }
    public void setRawRecordNumber(long rawRecordNumber) { this.rawRecordNumber = rawRecordNumber; }

    public String getParserName() { return parserName; }
    public void setParserName(String parserName) { this.parserName = parserName; }

    public String getParserVersion() { return parserVersion; }
    public void setParserVersion(String parserVersion) { this.parserVersion = parserVersion; }

    public String getEventFingerprint() { return eventFingerprint; }
    public void setEventFingerprint(String eventFingerprint) { this.eventFingerprint = eventFingerprint; }

    public Instant getTimestampUtc() { return timestampUtc; }
    public void setTimestampUtc(Instant timestampUtc) { this.timestampUtc = timestampUtc; }

    public String getTimestampOriginal() { return timestampOriginal; }
    public void setTimestampOriginal(String timestampOriginal) { this.timestampOriginal = timestampOriginal; }

    public boolean isTimestampInferred() { return timestampInferred; }
    public void setTimestampInferred(boolean timestampInferred) { this.timestampInferred = timestampInferred; }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public EventCategory getCategory() { return category; }
    public void setCategory(EventCategory category) { this.category = category; }

    public EventSeverity getSeverity() { return severity; }
    public void setSeverity(EventSeverity severity) { this.severity = severity; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getDestinationIp() { return destinationIp; }
    public void setDestinationIp(String destinationIp) { this.destinationIp = destinationIp; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getHostname() { return hostname; }
    public void setHostname(String hostname) { this.hostname = hostname; }

    public String getDomain() { return domain; }
    public void setDomain(String domain) { this.domain = domain; }

    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }

    public EventOutcome getOutcome() { return outcome; }
    public void setOutcome(EventOutcome outcome) { this.outcome = outcome; }

    public String getRawPayload() { return rawPayload; }
    public void setRawPayload(String rawPayload) { this.rawPayload = rawPayload; }

    public String getParsedAttributes() { return parsedAttributes; }
    public void setParsedAttributes(String parsedAttributes) { this.parsedAttributes = parsedAttributes; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
