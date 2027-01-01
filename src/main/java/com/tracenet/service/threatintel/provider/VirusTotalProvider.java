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
 * VirusTotal v3 API adapter (https://docs.virustotal.com/reference/overview).
 * Requires environment variable VIRUSTOTAL_API_KEY passed via x-apikey header.
 * Default rate limit is conservative (4 req/min) to respect free-tier quotas.
 */
@Component
public class VirusTotalProvider extends AbstractHttpThreatIntelProvider {

    public static final String NAME = "VIRUSTOTAL";
    private final ObjectMapper objectMapper;

    @Autowired
    public VirusTotalProvider(ThreatIntelProperties properties, ObjectMapper objectMapper) {
        this(properties, objectMapper, null);
    }

    public VirusTotalProvider(ThreatIntelProperties properties, ObjectMapper objectMapper, RestClient customRestClient) {
        super(properties, properties.getVirustotal(), customRestClient);
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerName() {
        return NAME;
    }

    @Override
    public Set<IndicatorType> supportedTypes() {
        return Set.of(
                IndicatorType.IP_ADDRESS,
                IndicatorType.DOMAIN,
                IndicatorType.FILE_HASH_MD5,
                IndicatorType.FILE_HASH_SHA1,
                IndicatorType.FILE_HASH_SHA256
        );
    }

    @Override
    public ProviderLookupResult lookup(IndicatorType type, String normalizedValue) {
        if (!isEnabled() || !isConfigured()) {
            return ProviderLookupResult.notConfigured(NAME, sourceReliability());
        }
        String collection = switch (type) {
            case IP_ADDRESS -> "ip_addresses";
            case DOMAIN -> "domains";
            case FILE_HASH_MD5, FILE_HASH_SHA1, FILE_HASH_SHA256 -> "files";
            default -> null;
        };
        if (collection == null) {
            return ProviderLookupResult.noData(NAME, sourceReliability(), null);
        }

        try {
            String raw = restClient.get()
                    .uri("/api/v3/{collection}/{id}", collection, normalizedValue)
                    .header("x-apikey", config.getApiKey().trim())
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(String.class);

            String bounded = HttpResponseSanitizer.truncateBody(raw, properties.getMaxResponseBytes());
            JsonNode data = objectMapper.readTree(bounded).path("data");
            JsonNode attrs = data.path("attributes");
            JsonNode stats = attrs.path("last_analysis_stats");
            if (stats.isMissingNode() || stats.isNull()) {
                return ProviderLookupResult.noData(NAME, sourceReliability(), data.path("id").asText(normalizedValue));
            }

            int malicious = stats.path("malicious").asInt(0);
            int suspicious = stats.path("suspicious").asInt(0);
            int harmless = stats.path("harmless").asInt(0);
            int undetected = stats.path("undetected").asInt(0);
            int totalEngines = malicious + suspicious + harmless + undetected;

            if (totalEngines == 0) {
                return ProviderLookupResult.noData(NAME, sourceReliability(), data.path("id").asText(normalizedValue));
            }

            IntelVerdict verdict;
            if (malicious >= 3) {
                verdict = IntelVerdict.MALICIOUS;
            } else if (malicious >= 1 || suspicious >= 2) {
                verdict = IntelVerdict.SUSPICIOUS;
            } else if (harmless > 0 && malicious == 0 && suspicious == 0) {
                verdict = IntelVerdict.BENIGN;
            } else {
                verdict = IntelVerdict.INCONCLUSIVE;
            }

            int reputationScore = (int) Math.round(((malicious * 1.0 + suspicious * 0.5) / totalEngines) * 100.0);
            BigDecimal confidence = BigDecimal.valueOf(Math.min(1.0, (double) totalEngines / 50.0))
                    .setScale(2, RoundingMode.HALF_UP);

            List<String> tags = new ArrayList<>();
            if (attrs.has("tags") && attrs.get("tags").isArray()) {
                attrs.get("tags").forEach(t -> tags.add(t.asText()));
            }
            List<String> families = new ArrayList<>();
            JsonNode threatLabel = attrs.path("popular_threat_classification").path("suggested_threat_label");
            if (threatLabel.isTextual() && !threatLabel.asText().isBlank()) {
                families.add(threatLabel.asText());
            }

            Instant lastAnalysis = attrs.has("last_analysis_date")
                    ? Instant.ofEpochSecond(attrs.get("last_analysis_date").asLong())
                    : null;

            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("malicious", malicious);
            summary.put("suspicious", suspicious);
            summary.put("harmless", harmless);
            summary.put("undetected", undetected);
            summary.put("totalEngines", totalEngines);

            return new ProviderLookupResult(
                    NAME,
                    ProviderResponseStatus.SUCCESS,
                    verdict,
                    Math.min(100, Math.max(0, reputationScore)),
                    confidence,
                    sourceReliability(),
                    "vt:" + data.path("id").asText(normalizedValue),
                    HttpResponseSanitizer.normalizeTags(tags),
                    (malicious > 0 || suspicious > 0) ? List.of("multi-engine-detection") : List.of(),
                    HttpResponseSanitizer.normalizeTags(families),
                    List.of(),
                    summary,
                    null,
                    lastAnalysis,
                    null,
                    false
            );
        } catch (Exception ex) {
            return mapHttpException(ex);
        }
    }
}
