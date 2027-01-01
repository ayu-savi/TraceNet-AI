package com.tracenet.service.threatintel.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.config.ThreatIntelProperties;
import com.tracenet.domain.threatintel.IndicatorType;
import com.tracenet.domain.threatintel.IntelVerdict;
import com.tracenet.domain.threatintel.ProviderResponseStatus;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.*;

/**
 * AbuseIPDB v2 adapter (https://docs.abuseipdb.com/).
 * Requires environment variable ABUSEIPDB_API_KEY; never leaks key in URLs or logs.
 */
@Component
public class AbuseIpDbProvider extends AbstractHttpThreatIntelProvider {

    public static final String NAME = "ABUSEIPDB";
    private final ObjectMapper objectMapper;

    @Autowired
    public AbuseIpDbProvider(ThreatIntelProperties properties, ObjectMapper objectMapper) {
        this(properties, objectMapper, null);
    }

    public AbuseIpDbProvider(ThreatIntelProperties properties, ObjectMapper objectMapper, RestClient customRestClient) {
        super(properties, properties.getAbuseipdb(), customRestClient);
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerName() {
        return NAME;
    }

    @Override
    public Set<IndicatorType> supportedTypes() {
        return Set.of(IndicatorType.IP_ADDRESS);
    }

    @Override
    public ProviderLookupResult lookup(IndicatorType type, String normalizedValue) {
        if (!isEnabled() || !isConfigured()) {
            return ProviderLookupResult.notConfigured(NAME, sourceReliability());
        }
        if (!supports(type)) {
            return ProviderLookupResult.noData(NAME, sourceReliability(), null);
        }
        try {
            String raw = restClient.get()
                    .uri(uriBuilder -> uriBuilder
                            .path("/api/v2/check")
                            .queryParam("ipAddress", normalizedValue)
                            .queryParam("maxAgeInDays", 90)
                            .build())
                    .header("Key", config.getApiKey().trim())
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(String.class);

            String bounded = HttpResponseSanitizer.truncateBody(raw, properties.getMaxResponseBytes());
            JsonNode data = objectMapper.readTree(bounded).path("data");
            if (data.isMissingNode() || data.isNull()) {
                return ProviderLookupResult.noData(NAME, sourceReliability(), null);
            }

            int score = data.path("abuseConfidenceScore").asInt(0);
            int totalReports = data.path("totalReports").asInt(0);
            boolean isWhitelisted = data.path("isWhitelisted").asBoolean(false);
            String countryCode = data.path("countryCode").asText(null);
            String isp = data.path("isp").asText(null);
            String usageType = data.path("usageType").asText(null);
            Instant lastReported = parseInstant(data.path("lastReportedAt").asText(null));

            IntelVerdict verdict;
            if (totalReports == 0 && score == 0) {
                verdict = isWhitelisted ? IntelVerdict.BENIGN : IntelVerdict.NO_INTELLIGENCE;
            } else if (score >= 75) {
                verdict = IntelVerdict.MALICIOUS;
            } else if (score >= 25) {
                verdict = IntelVerdict.SUSPICIOUS;
            } else if (isWhitelisted) {
                verdict = IntelVerdict.BENIGN;
            } else {
                verdict = IntelVerdict.INCONCLUSIVE;
            }

            BigDecimal confidence = totalReports > 0
                    ? BigDecimal.valueOf(score).divide(BigDecimal.valueOf(100), 2, RoundingMode.HALF_UP)
                    : null;

            List<String> tags = new ArrayList<>();
            if (usageType != null && !usageType.isBlank()) tags.add(usageType);
            if (isWhitelisted) tags.add("whitelisted");
            if (data.path("isTor").asBoolean(false)) tags.add("tor-exit");

            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("totalReports", totalReports);
            summary.put("distinctUsers", data.path("numDistinctUsers").asInt(0));
            if (countryCode != null) summary.put("countryCode", countryCode);
            if (isp != null) summary.put("isp", isp);

            ProviderResponseStatus status = (totalReports == 0 && !isWhitelisted)
                    ? ProviderResponseStatus.NO_DATA
                    : ProviderResponseStatus.SUCCESS;

            return new ProviderLookupResult(
                    NAME,
                    status,
                    verdict,
                    totalReports > 0 ? Math.min(100, Math.max(0, score)) : null,
                    confidence,
                    sourceReliability(),
                    "abuseipdb:" + normalizedValue,
                    HttpResponseSanitizer.normalizeTags(tags),
                    score >= 25 ? List.of("ip-abuse") : List.of(),
                    List.of(),
                    List.of(),
                    summary,
                    null,
                    lastReported,
                    null,
                    false
            );
        } catch (Exception ex) {
            return mapHttpException(ex);
        }
    }

    private Instant parseInstant(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return Instant.parse(value);
        } catch (Exception ex) {
            return null;
        }
    }
}
