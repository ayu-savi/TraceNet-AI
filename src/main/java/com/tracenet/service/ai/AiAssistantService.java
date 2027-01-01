package com.tracenet.service.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiConversationResponse;
import com.tracenet.api.ai.dto.AiIntelligenceDtos.StructuredAiResponseDto;
import com.tracenet.api.ai.dto.AiMessageResponse;
import com.tracenet.api.common.ResourceNotFoundException;
import com.tracenet.domain.ai.AiConversation;
import com.tracenet.domain.ai.AiConversationRepository;
import com.tracenet.domain.ai.AiMessage;
import com.tracenet.domain.ai.AiMessageRepository;
import com.tracenet.domain.ai.AiMessageRole;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.investigation.InvestigationRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class AiAssistantService {

    private final InvestigationRepository investigationRepository;
    private final AiConversationRepository conversationRepository;
    private final AiMessageRepository messageRepository;
    private final InvestigationContextRetriever contextRetriever;
    private final LlmClient llmClient;
    private final CitationValidator citationValidator;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;
    private final TransactionTemplate transactionTemplate;

    private InvestigationContextEngine contextEngine;
    private StructuredResponseParser structuredResponseParser;
    private AiInvestigationIntelligenceService intelligenceService;

    public AiAssistantService(
            InvestigationRepository investigationRepository,
            AiConversationRepository conversationRepository,
            AiMessageRepository messageRepository,
            InvestigationContextRetriever contextRetriever,
            LlmClient llmClient,
            CitationValidator citationValidator,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper,
            TransactionTemplate transactionTemplate
    ) {
        this.investigationRepository = investigationRepository;
        this.conversationRepository = conversationRepository;
        this.messageRepository = messageRepository;
        this.contextRetriever = contextRetriever;
        this.llmClient = llmClient;
        this.citationValidator = citationValidator;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
        this.transactionTemplate = transactionTemplate;
    }

    @Autowired(required = false)
    public void setIntelligenceComponents(
            InvestigationContextEngine contextEngine,
            StructuredResponseParser structuredResponseParser,
            AiInvestigationIntelligenceService intelligenceService
    ) {
        this.contextEngine = contextEngine;
        this.structuredResponseParser = structuredResponseParser;
        this.intelligenceService = intelligenceService;
    }

    @Transactional(readOnly = true)
    public List<AiConversationResponse> listConversations(UUID investigationId) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        return conversationRepository.findByInvestigationIdOrderByUpdatedAtDesc(investigationId).stream()
                .map(this::toConversationResponse)
                .toList();
    }

    @Transactional
    public AiConversationResponse createConversation(UUID investigationId, UUID userId, String title) {
        if (!investigationRepository.existsById(investigationId)) {
            throw new ResourceNotFoundException("Investigation not found: " + investigationId);
        }
        AiConversation conversation = conversationRepository.save(
                new AiConversation(investigationId, userId, title)
        );
        return toConversationResponse(conversation);
    }

    @Transactional(readOnly = true)
    public List<AiMessageResponse> listMessages(UUID investigationId, UUID conversationId) {
        conversationRepository.findByIdAndInvestigationId(conversationId, investigationId)
                .orElseThrow(() -> new ResourceNotFoundException("Conversation not found: " + conversationId));
        String currentFp = contextEngine != null ? contextEngine.computeCurrentFingerprint(investigationId) : null;
        return messageRepository.findByConversationIdOrderByCreatedAtAsc(conversationId).stream()
                .map(m -> toMessageResponse(m, currentFp))
                .toList();
    }

    /**
     * Intentionally NOT @Transactional: external LLM HTTP calls must never hold a DB transaction open.
     */
    public AiMessageResponse sendMessage(
            UUID investigationId,
            UUID conversationId,
            UUID actorUserId,
            String userContent,
            String ipAddress,
            String userAgent
    ) {
        AiConversation conversation = transactionTemplate.execute(status -> {
            AiConversation conv = conversationRepository.findByIdAndInvestigationId(conversationId, investigationId)
                    .orElseThrow(() -> new ResourceNotFoundException("Conversation not found: " + conversationId));
            messageRepository.save(new AiMessage(conversationId, AiMessageRole.USER, userContent.trim(), "[]", 0, null));
            return conv;
        });

        String sanitizedText;
        String citationsJson;
        String structuredJson = "{}";
        com.tracenet.domain.ai.EpistemicClassification epistemic = null;
        Instant snapshotAt = Instant.now();
        String fingerprint = null;
        int stripped;
        String modelId;
        int verifiedCount;

        if (contextEngine != null && structuredResponseParser != null && intelligenceService != null) {
            InvestigationContextEngine.AssembledContext assembled =
                    contextEngine.assemble(investigationId, userContent, conversationId);
            snapshotAt = assembled.freshness().contextSnapshotAt();
            fingerprint = assembled.freshness().contextFingerprint();

            LlmClient.LlmResponse llmResponse = llmClient.generate(userContent, assembled);
            modelId = llmResponse.modelIdentifier();

            StructuredResponseParser.ParsedStructuredResult parsed =
                    structuredResponseParser.parseOrFallback(
                            investigationId,
                            llmResponse.content(),
                            assembled.intent(),
                            assembled.freshness()
                    );

            StructuredAiResponseDto enrichedDto = new StructuredAiResponseDto(
                    parsed.structuredResponse().intent(),
                    parsed.structuredResponse().dominantClassification(),
                    parsed.structuredResponse().mainAnswer(),
                    parsed.structuredResponse().conciseExplanation(),
                    parsed.structuredResponse().keyFindings(),
                    parsed.structuredResponse().evidenceReferences(),
                    parsed.structuredResponse().externalIntelligenceReferences(),
                    parsed.structuredResponse().analyticalInferences(),
                    parsed.structuredResponse().unverifiedHypotheses(),
                    parsed.structuredResponse().uncertaintiesAndLimitations(),
                    intelligenceService.buildRecommendations(assembled),
                    intelligenceService.buildMitreReferences(assembled),
                    parsed.structuredResponse().confidenceExplanation(),
                    assembled.freshness(),
                    parsed.fallbackUsed()
            );

            sanitizedText = parsed.sanitizedAnswerText();
            citationsJson = toJson(parsed.verifiedCitations());
            structuredJson = toJson(enrichedDto);
            epistemic = enrichedDto.dominantClassification();
            stripped = parsed.unverifiedStripped();
            verifiedCount = parsed.verifiedCitations().size();
        } else {
            InvestigationContextRetriever.InvestigationContext context = contextRetriever.retrieve(investigationId);
            LlmClient.LlmResponse llmResponse = llmClient.generate(userContent, context);
            CitationValidator.ValidationResult validated = citationValidator.validateAndStrip(
                    investigationId, llmResponse.content()
            );
            sanitizedText = validated.sanitizedContent();
            citationsJson = toJson(validated.verifiedCitations());
            stripped = validated.unverifiedStripped();
            modelId = llmResponse.modelIdentifier();
            verifiedCount = validated.verifiedCitations().size();
        }

        final String finalText = sanitizedText;
        final String finalCitations = citationsJson;
        final String finalStructured = structuredJson;
        final com.tracenet.domain.ai.EpistemicClassification finalEpistemic = epistemic;
        final Instant finalSnapshot = snapshotAt;
        final String finalFp = fingerprint;
        final int finalStripped = stripped;
        final String finalModel = modelId;
        final int finalVerifiedCount = verifiedCount;

        return transactionTemplate.execute(status -> {
            AiMessage msg = new AiMessage(
                    conversation.getId(),
                    AiMessageRole.ASSISTANT,
                    finalText,
                    finalCitations,
                    finalStripped,
                    finalModel
            );
            msg.setStructuredResponse(finalStructured);
            msg.setEpistemicClassification(finalEpistemic);
            msg.setContextSnapshotAt(finalSnapshot);
            msg.setContextFingerprint(finalFp);
            AiMessage assistantMsg = messageRepository.save(msg);

            conversation.setUpdatedAt(Instant.now());
            conversationRepository.save(conversation);

            Map<String, Object> auditDetails = new LinkedHashMap<>();
            auditDetails.put("conversationId", conversationId.toString());
            auditDetails.put("verifiedCitations", finalVerifiedCount);
            auditDetails.put("unverifiedStripped", finalStripped);
            auditDetails.put("model", finalModel);
            if (finalFp != null) {
                auditDetails.put("contextFingerprint", finalFp);
            }
            auditLogRepository.save(new AuditLog(
                    actorUserId,
                    investigationId,
                    "AI_ASSISTANT_QUERY",
                    "AI_CONVERSATION",
                    conversationId.toString(),
                    ipAddress,
                    userAgent,
                    toJson(auditDetails)
            ));

            return toMessageResponse(assistantMsg, finalFp);
        });
    }

    private AiConversationResponse toConversationResponse(AiConversation c) {
        return new AiConversationResponse(
                c.getId(), c.getInvestigationId(), c.getUserId(), c.getTitle(), c.getCreatedAt(), c.getUpdatedAt()
        );
    }

    private AiMessageResponse toMessageResponse(AiMessage m, String currentFingerprint) {
        boolean stale = m.getRole() == AiMessageRole.ASSISTANT
                && currentFingerprint != null
                && m.getContextFingerprint() != null
                && !currentFingerprint.equals(m.getContextFingerprint());
        return new AiMessageResponse(
                m.getId(),
                m.getConversationId(),
                m.getRole(),
                m.getContent(),
                m.getCitations(),
                m.getUnverifiedCitationsStripped(),
                m.getModelIdentifier(),
                m.getCreatedAt(),
                m.getStructuredResponse(),
                m.getEpistemicClassification(),
                m.getContextSnapshotAt(),
                stale
        );
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "[]";
        }
    }
}
