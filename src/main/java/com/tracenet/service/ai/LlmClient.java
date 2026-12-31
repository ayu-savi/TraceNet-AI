package com.tracenet.service.ai;

public interface LlmClient {

    record LlmResponse(String content, String modelIdentifier) {}

    LlmResponse generate(String userQuestion, InvestigationContextRetriever.InvestigationContext context);
}
