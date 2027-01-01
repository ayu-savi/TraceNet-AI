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
import java.time.Instant;
import java.util.*;

/**
 * AlienVault OTX DirectConnect adapter (https://otx.alienvault.com/api).
 * Requires environment variable ALIENVAULT_OTX_API_KEY passed via X-OTX-API-KEY header.
 */
@Component
public class AlienVaultOtxProvider extends AbstractHttpThreatIntelProvider {

    public static final String NAME = "ALIENVAULT_OTX";
    private final ObjectMapper objectMapper;

    @Autowired
    public AlienVaultOtxProvider(ThreatIntelProperties properties, ObjectMapper objectMapper) {
        this(properties, objectMapper, null);
    }

    public AlienVaultOtxProvider(ThreatIntelProperties properties, ObjectMapper objectMapper, RestClient customRestClient) {
        super(properties, properties.getAlienvaultOtx(), customRestClient);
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
                IndicatorType.URL,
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
        String otxType = toOtxIndicatorType(type, normalizedValue);
        if (otxType == null) {
            return ProviderLookupResult.noData(NAME, sourceReliability(), null);
        }

        try {
            String raw = restClient.get()
                    .uri("/api/v1/indicators/{type}/{indicator}/general", otxType, normalizedValue)
                    .header("X-OTX-API-KEY", config.getApiKey().trim())
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(String.class);

            String bounded = HttpResponseSanitizer.truncateBody(raw, properties.getMaxResponseBytes());
            JsonNode root = objectMapper.readTree(bounded);
            JsonNode pulseInfo = root.path("pulse_info");
            int pulseCount = pulseInfo.path("count").asInt(0);

            if (pulseCount == 0) {
                return ProviderLookupResult.noData(NAME, sourceReliability(), "otx:" + normalizedValue);
            }

            List<String> rawTags = new ArrayList<>();
            List<String> rawMalware = new ArrayList<>();
            List<String> rawMitre = new ArrayList<>();
            Instant firstSeen = null;
            Instant lastSeen = null;

            JsonNode pulses = pulseInfo.path("pulses");
            if (pulses.isArray()) {
                for (JsonNode pulse : pulses) {
                    if (pulse.has("tags") && pulse.get("tags").isArray()) {
                        pulse.get("tags").forEach(t -> rawTags.add(t.asText()));
                    }
                    if (pulse.has("malware_families") && pulse.get("malware_families").isArray()) {
                        pulse.get("malware_families").forEach(m -> {
                            if (m.isObject() && m.has("display_name")) rawMalware.add(m.get("display_name").asText());
                            else if (m.isTextual()) rawMalware.add(m.asText());
                        });
                    }
                    if (pulse.has("attack_ids") && pulse.get("attack_ids").isArray()) {
                        pulse.get("attack_ids").forEach(a -> {
                            if (a.isObject() && a.has("id")) rawMitre.add(a.get("id").asText());
                            else if (a.isTextual()) rawMitre.add(a.asText());
                        });
                    }
                    Instant created = parseInstant(pulse.path("created").asText(null));
                    Instant modified = parseInstant(pulse.path("modified").asText(null));
                    if (created != null && (firstSeen == null || created.isBefore(firstSeen))) firstSeen = created;
                    if (modified != null && (lastSeen == null || modified.isAfter(lastSeen))) lastSeen = modified;
                }
            }

            // OTX pulse count indicates community threat-report presence; not an automatic malicious proof
            IntelVerdict verdict = pulseCount >= 5 ? IntelVerdict.MALICIOUS
                    : pulseCount >= 1 ? IntelVerdict.SUSPICIOUS
                    : IntelVerdict.NO_INTELLIGENCE;

            List<String> malwareFamilies = HttpResponseSanitizer.normalizeTags(rawMalware);
            List<String> mitreIds = HttpResponseSanitizer.extractMitreTechniqueIds(rawMitre);

            Map<String, Object> summary = new LinkedHashMap<>();
            summary.put("pulseCount", pulseCount);
            if (!malwareFamilies.isEmpty()) summary.put("malwareFamilyCount", malwareFamilies.size());
            if (!mitreIds.isEmpty()) summary.put("mitreCount", mitreIds.size());

            // OTX does not emit a numeric confidence score; leave confidence null instead of fabricating one
            return new ProviderLookupResult(
                    NAME,
                    ProviderResponseStatus.SUCCESS,
                    verdict,
                    null,
                    (BigDecimal) null,
                    sourceReliability(),
                    "otx:" + normalizedValue,
                    HttpResponseSanitizer.normalizeTags(rawTags),
                    List.of("threat-pulse"),
                    malwareFamilies,
                    mitreIds,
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

    private String toOtxIndicatorType(IndicatorType type, String value) {
        return switch (type) {
            case IP_ADDRESS -> value.contains(":") ? "IPv6" : "IPv4";
            case DOMAIN -> "domain";
            case URL -> "url";
            case FILE_HASH_MD5, FILE_HASH_SHA1, FILE_HASH_SHA256 -> "file";
            default -> null;
        };
    }

    private Instant parseInstant(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            return Instant.parse(value.endsWith("Z") ? value : value + "Z");
        } catch (Exception ex) {
            return null;
        }
    }
}
