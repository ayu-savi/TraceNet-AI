package com.tracenet.service.threatintel.provider;

import com.tracenet.config.ThreatIntelProperties;
import com.tracenet.domain.threatintel.ProviderResponseStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.util.StringUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.math.BigDecimal;
import java.net.SocketTimeoutException;

abstract class AbstractHttpThreatIntelProvider implements ThreatIntelProvider {

    protected final ThreatIntelProperties properties;
    protected final ThreatIntelProperties.ProviderConfig config;
    protected final RestClient restClient;

    protected AbstractHttpThreatIntelProvider(
            ThreatIntelProperties properties,
            ThreatIntelProperties.ProviderConfig config,
            RestClient customRestClient
    ) {
        this.properties = properties;
        this.config = config;
        if (customRestClient != null) {
            this.restClient = customRestClient;
        } else {
            SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(Math.max(500, properties.getConnectTimeoutMs()));
            factory.setReadTimeout(Math.max(1000, properties.getReadTimeoutMs()));
            String baseUrl = StringUtils.hasText(config.getBaseUrl()) ? config.getBaseUrl().trim() : "https://localhost";
            validateHttpsBaseUrl(baseUrl);
            this.restClient = RestClient.builder()
                    .baseUrl(baseUrl)
                    .requestFactory(factory)
                    .build();
        }
    }

    private void validateHttpsBaseUrl(String baseUrl) {
        if (!baseUrl.startsWith("https://")) {
            throw new IllegalArgumentException("Threat intelligence provider base URL must use HTTPS: " + providerName());
        }
    }

    @Override
    public boolean isEnabled() {
        return properties.isEnabled() && config.isEnabled();
    }

    @Override
    public boolean isConfigured() {
        return StringUtils.hasText(config.getApiKey());
    }

    @Override
    public BigDecimal sourceReliability() {
        return config.getReliability() != null ? config.getReliability() : new BigDecimal("0.70");
    }

    @Override
    public int rateLimitPerMinute() {
        return Math.max(1, config.getRateLimitPerMinute());
    }

    protected ProviderLookupResult mapHttpException(Exception ex) {
        String apiKey = config.getApiKey();
        if (ex instanceof RestClientResponseException httpEx) {
            int code = httpEx.getStatusCode().value();
            if (code == 404) {
                return ProviderLookupResult.noData(providerName(), sourceReliability(), null);
            }
            if (code == 429) {
                return ProviderLookupResult.failure(
                        providerName(),
                        ProviderResponseStatus.RATE_LIMITED,
                        sourceReliability(),
                        "Provider returned HTTP 429 rate limit exceeded.",
                        false
                );
            }
            if (code == 401 || code == 403) {
                return ProviderLookupResult.failure(
                        providerName(),
                        ProviderResponseStatus.ERROR,
                        sourceReliability(),
                        "Provider rejected authentication credentials (HTTP " + code + ").",
                        false
                );
            }
            boolean isTransient = code >= 500;
            return ProviderLookupResult.failure(
                    providerName(),
                    ProviderResponseStatus.ERROR,
                    sourceReliability(),
                    HttpResponseSanitizer.sanitizeError("Provider HTTP " + code + ": " + httpEx.getStatusText(), apiKey),
                    isTransient
            );
        }
        if (ex instanceof ResourceAccessException accessEx) {
            boolean isTimeout = accessEx.getCause() instanceof SocketTimeoutException
                    || (accessEx.getMessage() != null && accessEx.getMessage().toLowerCase().contains("timed out"));
            return ProviderLookupResult.failure(
                    providerName(),
                    isTimeout ? ProviderResponseStatus.TIMEOUT : ProviderResponseStatus.ERROR,
                    sourceReliability(),
                    isTimeout ? "Provider request timed out." : "Provider network connection failed.",
                    true
            );
        }
        return ProviderLookupResult.failure(
                providerName(),
                ProviderResponseStatus.ERROR,
                sourceReliability(),
                HttpResponseSanitizer.sanitizeError(ex.getMessage(), apiKey),
                false
        );
    }
}
