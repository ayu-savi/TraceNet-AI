package com.tracenet.service.threatintel.provider;

import com.tracenet.domain.threatintel.IntelVerdict;
import com.tracenet.domain.threatintel.ProviderResponseStatus;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public record ProviderLookupResult(
        String providerName,
        ProviderResponseStatus status,
        IntelVerdict verdict,
        Integer reputationScore,
        BigDecimal confidenceScore,
        BigDecimal sourceReliability,
        String providerReferenceId,
        List<String> tags,
        List<String> threatCategories,
        List<String> malwareFamilies,
        List<String> mitreTechniques,
        Map<String, Object> rawSummary,
        Instant providerFirstSeenUtc,
        Instant providerLastSeenUtc,
        String errorMessage,
        boolean transientFailure
) {
    public static ProviderLookupResult notConfigured(String providerName, BigDecimal reliability) {
        return new ProviderLookupResult(
                providerName,
                ProviderResponseStatus.NOT_CONFIGURED,
                IntelVerdict.UNKNOWN,
                null,
                null,
                reliability,
                null,
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                Map.of(),
                null,
                null,
                "Provider API credentials are not configured on the backend.",
                false
        );
    }

    public static ProviderLookupResult skippedNonPublic(String providerName, BigDecimal reliability, String scope) {
        return new ProviderLookupResult(
                providerName,
                ProviderResponseStatus.SKIPPED_NON_PUBLIC,
                IntelVerdict.UNKNOWN,
                null,
                null,
                reliability,
                null,
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                Map.of("ipScope", scope),
                null,
                null,
                "Skipped external lookup for non-public/reserved indicator (" + scope + ").",
                false
        );
    }

    public static ProviderLookupResult noData(String providerName, BigDecimal reliability, String referenceId) {
        return new ProviderLookupResult(
                providerName,
                ProviderResponseStatus.NO_DATA,
                IntelVerdict.NO_INTELLIGENCE,
                null,
                null,
                reliability,
                referenceId,
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                Map.of(),
                null,
                null,
                null,
                false
        );
    }

    public static ProviderLookupResult failure(
            String providerName,
            ProviderResponseStatus status,
            BigDecimal reliability,
            String safeMessage,
            boolean transientFailure
    ) {
        return new ProviderLookupResult(
                providerName,
                status,
                IntelVerdict.UNKNOWN,
                null,
                null,
                reliability,
                null,
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                Map.of(),
                null,
                null,
                safeMessage,
                transientFailure
        );
    }
}
