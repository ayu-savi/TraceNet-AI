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
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.*;

/**
 * abuse.ch URLhaus API adapter (https://urlhaus-api.abuse.ch/).
 * Requires environment variable URLHAUS_AUTH_KEY passed via Auth-Key header.
 */
@Component
public class UrlHausProvider extends AbstractHttpThreatIntelProvider {

    public static final String NAME = "URLHAUS";
    private final ObjectMapper objectMapper;

    @Autowired
    public UrlHausProvider(ThreatIntelProperties properties, ObjectMapper objectMapper) {
        this(properties, objectMapper, null);
    }

    public UrlHausProvider(ThreatIntelProperties properties, ObjectMapper objectMapper, RestClient customRestClient) {
        super(properties, properties.getUrlhaus(), customRestClient);
        this.objectMapper = objectMapper;
    }

    @Override
    public String providerName() {
        return NAME;
    }

    @Override
    public Set<IndicatorType> supportedTypes() {
        return Set.of(
                IndicatorType.URL,
                IndicatorType.DOMAIN,
                IndicatorType.FILE_HASH_MD5,
                IndicatorType.FILE_HASH_SHA256
        );
    }

    @Override
    public ProviderLookupResult lookup(IndicatorType type, String normalizedValue) {
        if (!isEnabled() || !isConfigured()) {
            return ProviderLookupResult.notConfigured(NAME, sourceReliability());
        }
        String endpoint;
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        switch (type) {
            case URL -> {
                endpoint = "/v1/url/";
                form.add("url", normalizedValue);
            }
            case DOMAIN -> {
                endpoint = "/v1/host/";
                form.add("host", normalizedValue);
            }
            case FILE_HASH_MD5 -> {
                endpoint = "/v1/payload/";
                form.add("md5_hash", normalizedValue);
            }
            case FILE_HASH_SHA256 -> {
                endpoint = "/v1/payload/";
                form.add("sha256_hash", normalizedValue);
            }
            default -> {
                return ProviderLookupResult.noData(NAME, sourceReliability(), null);
            }
        }

        try {
            String raw = restClient.post()
                    .uri(endpoint)
                    .header("Auth-Key", config.getApiKey().trim())
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(String.class);

            String bounded = HttpResponseSanitizer.truncateBody(raw, properties.getMaxResponseBytes());
            JsonNode root = objectMapper.readTree(bounded);
            String queryStatus = root.path("query_status").asText("");
            if ("no_results".equalsIgnoreCase(queryStatus)) {
                return ProviderLookupResult.noData(NAME, sourceReliability(), "urlhaus:" + normalizedValue);
            }
            if (!"ok".equalsIgnoreCase(queryStatus)) {
                return ProviderLookupResult.failure(
                        NAME,
                        ProviderResponseStatus.ERROR,
                        sourceReliability(),
                        HttpResponseSanitizer.sanitizeError("URLhaus query_status: " + queryStatus, config.getApiKey()),
                        false
                );
            }

            List<String> tags = new ArrayList<>();
            List<String> families = new ArrayList<>();
            String threat = root.path("threat").asText(null);
            String signature = root.path("signature").asText(null);
            String refId = root.path("id").asText(normalizedValue);
            if (root.has("tags") && root.get("tags").isArray()) {
                root.get("tags").forEach(t -> tags.add(t.asText()));
            }
            if (signature != null && !signature.isBlank()) {
                families.add(signature);
            }

            Instant firstSeen = parseUrlHausTimestamp(root.path("date_added").asText(root.path("firstseen").asText(null)));
            Instant lastSeen = parseUrlHausTimestamp(root.path("last_online").asText(root.path("lastseen").asText(null)));

            Map<String, Object> summary = new LinkedHashMap<>();
            if (threat != null) summary.put("threat", threat);
            if (root.has("url_status")) summary.put("urlStatus", root.get("url_status").asText());
            if (root.has("url_count")) summary.put("urlCount", root.get("url_count").asInt());

            // URLhaus does not emit a numeric confidence score; preserve null instead of fabricating
            return new ProviderLookupResult(
                    NAME,
                    ProviderResponseStatus.SUCCESS,
                    IntelVerdict.MALICIOUS,
                    null,
                    (BigDecimal) null,
                    sourceReliability(),
                    "urlhaus:" + refId,
                    HttpResponseSanitizer.normalizeTags(tags),
                    threat != null && !threat.isBlank() ? List.of(threat.toLowerCase(Locale.ROOT)) : List.of("malware-distribution"),
                    HttpResponseSanitizer.normalizeTags(families),
                    List.of(),
                    summary,
                    firstSeen,
                    lastSeen,
                    null,
                    false
            );
        } catch (Exception ex) {
            return mapHttpException(ex);
        }
    }

    private Instant parseUrlHausTimestamp(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            String normalized = raw.replace(" UTC", "Z").replace(' ', 'T');
            if (!normalized.endsWith("Z")) normalized += "Z";
            return Instant.parse(normalized);
        } catch (Exception ex) {
            return null;
        }
    }
}
