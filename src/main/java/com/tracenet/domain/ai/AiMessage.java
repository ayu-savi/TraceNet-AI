package com.tracenet.domain.ai;

import jakarta.persistence.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "ai_messages")
public class AiMessage {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "conversation_id", nullable = false)
    private UUID conversationId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private AiMessageRole role;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String content;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "citations", nullable = false)
    private String citations = "[]";

    @Column(name = "unverified_citations_stripped", nullable = false)
    private int unverifiedCitationsStripped = 0;

    @Column(name = "model_identifier", length = 100)
    private String modelIdentifier;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "structured_response", nullable = false)
    private String structuredResponse = "{}";

    @Enumerated(EnumType.STRING)
    @Column(name = "epistemic_classification", length = 32)
    private EpistemicClassification epistemicClassification;

    @Column(name = "context_snapshot_at")
    private Instant contextSnapshotAt;

    @Column(name = "context_fingerprint", length = 64)
    private String contextFingerprint;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public AiMessage() {}

    public AiMessage(
            UUID conversationId,
            AiMessageRole role,
            String content,
            String citations,
            int unverifiedCitationsStripped,
            String modelIdentifier
    ) {
        this.conversationId = conversationId;
        this.role = role;
        this.content = content;
        this.citations = citations != null ? citations : "[]";
        this.unverifiedCitationsStripped = unverifiedCitationsStripped;
        this.modelIdentifier = modelIdentifier;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getConversationId() { return conversationId; }
    public void setConversationId(UUID conversationId) { this.conversationId = conversationId; }

    public AiMessageRole getRole() { return role; }
    public void setRole(AiMessageRole role) { this.role = role; }

    public String getContent() { return content; }
    public void setContent(String content) { this.content = content; }

    public String getCitations() { return citations; }
    public void setCitations(String citations) { this.citations = citations; }

    public int getUnverifiedCitationsStripped() { return unverifiedCitationsStripped; }
    public void setUnverifiedCitationsStripped(int unverifiedCitationsStripped) {
        this.unverifiedCitationsStripped = unverifiedCitationsStripped;
    }

    public String getModelIdentifier() { return modelIdentifier; }
    public void setModelIdentifier(String modelIdentifier) { this.modelIdentifier = modelIdentifier; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public String getStructuredResponse() { return structuredResponse; }
    public void setStructuredResponse(String structuredResponse) {
        this.structuredResponse = structuredResponse != null ? structuredResponse : "{}";
    }

    public EpistemicClassification getEpistemicClassification() { return epistemicClassification; }
    public void setEpistemicClassification(EpistemicClassification epistemicClassification) {
        this.epistemicClassification = epistemicClassification;
    }

    public Instant getContextSnapshotAt() { return contextSnapshotAt; }
    public void setContextSnapshotAt(Instant contextSnapshotAt) { this.contextSnapshotAt = contextSnapshotAt; }

    public String getContextFingerprint() { return contextFingerprint; }
    public void setContextFingerprint(String contextFingerprint) { this.contextFingerprint = contextFingerprint; }
}
