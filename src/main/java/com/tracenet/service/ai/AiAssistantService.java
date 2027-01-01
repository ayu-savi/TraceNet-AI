package com.tracenet.service.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.ai.dto.AiConversationResponse;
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
        return messageRepository.findByConversationIdOrderByCreatedAtAsc(conversationId).stream()
                .map(this::toMessageResponse)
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

        InvestigationContextRetriever.InvestigationContext context = contextRetriever.retrieve(investigationId);
        LlmClient.LlmResponse llmResponse = llmClient.generate(userContent, context);
        CitationValidator.ValidationResult validated = citationValidator.validateAndStrip(
                investigationId, llmResponse.content()
        );

        String citationsJson = toJson(validated.verifiedCitations());

        return transactionTemplate.execute(status -> {
            AiMessage assistantMsg = messageRepository.save(new AiMessage(
                    conversation.getId(),
                    AiMessageRole.ASSISTANT,
                    validated.sanitizedContent(),
                    citationsJson,
                    validated.unverifiedStripped(),
                    llmResponse.modelIdentifier()
            ));
            conversation.setUpdatedAt(Instant.now());
            conversationRepository.save(conversation);

            Map<String, Object> auditDetails = new LinkedHashMap<>();
            auditDetails.put("conversationId", conversationId.toString());
            auditDetails.put("verifiedCitations", validated.verifiedCitations().size());
            auditDetails.put("unverifiedStripped", validated.unverifiedStripped());
            auditDetails.put("model", llmResponse.modelIdentifier());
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

            return toMessageResponse(assistantMsg);
        });
    }

    private AiConversationResponse toConversationResponse(AiConversation c) {
        return new AiConversationResponse(
                c.getId(), c.getInvestigationId(), c.getUserId(), c.getTitle(), c.getCreatedAt(), c.getUpdatedAt()
        );
    }

    private AiMessageResponse toMessageResponse(AiMessage m) {
        return new AiMessageResponse(
                m.getId(),
                m.getConversationId(),
                m.getRole(),
                m.getContent(),
                m.getCitations(),
                m.getUnverifiedCitationsStripped(),
                m.getModelIdentifier(),
                m.getCreatedAt()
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
