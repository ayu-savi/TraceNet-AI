package com.tracenet.service.ai;

public interface LlmClient {

    record LlmResponse(String content, String modelIdentifier) {}

    LlmResponse generate(String userQuestion, InvestigationContextRetriever.InvestigationContext context);

    default boolean isConfigured() {
        return false;
    }

    default String configuredModelIdentifier() {
        return "tracenet-offline-grounded-v2";
    }

    default LlmResponse generate(String userQuestion, InvestigationContextEngine.AssembledContext context) {
        return generate(userQuestion, context.toLegacyContext());
    }
}
