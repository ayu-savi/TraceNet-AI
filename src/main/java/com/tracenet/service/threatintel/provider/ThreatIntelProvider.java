package com.tracenet.service.threatintel.provider;

import com.tracenet.domain.threatintel.IndicatorType;

import java.math.BigDecimal;
import java.util.Set;

public interface ThreatIntelProvider {

    String providerName();

    boolean isEnabled();

    boolean isConfigured();

    BigDecimal sourceReliability();

    int rateLimitPerMinute();

    Set<IndicatorType> supportedTypes();

    default boolean supports(IndicatorType type) {
        return supportedTypes().contains(type);
    }

    ProviderLookupResult lookup(IndicatorType type, String normalizedValue);
}
