package com.tracenet.service.threatintel;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.threatintel.EnrichmentStatus;
import com.tracenet.domain.threatintel.IndicatorType;
import com.tracenet.domain.threatintel.IpScope;
import com.tracenet.domain.threatintel.ThreatIndicator;
import com.tracenet.domain.threatintel.ThreatIndicatorRepository;
import com.tracenet.service.analysis.EntityNormalizer;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic IOC extractor and normalizer reusing {@link EntityNormalizer}.
 * Strictly preserves evidence provenance and classifies IP/domain scope so internal
 * or RFC documentation indicators are never leaked to external intelligence providers.
 */
@Service
public class IocExtractionService {

    private static final int MAX_SAMPLE_LOCATIONS = 10;
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("\\b([A-Za-z0-9._%+\\-]+@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,})\\b");
    private static final Pattern URL_PATTERN = Pattern.compile("\\b((?:https?|hxxps?)://[^\\s\"'<>]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern HEX_HASH_PATTERN = Pattern.compile("\\b([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\\b");
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$");

    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final EvidenceRepository evidenceRepository;
    private final ThreatIndicatorRepository indicatorRepository;
    private final EntityNormalizer entityNormalizer;
    private final IpScopeClassifier ipScopeClassifier;
    private final ObjectMapper objectMapper;

    public IocExtractionService(
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            EvidenceRepository evidenceRepository,
            ThreatIndicatorRepository indicatorRepository,
            EntityNormalizer entityNormalizer,
            IpScopeClassifier ipScopeClassifier,
            ObjectMapper objectMapper
    ) {
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.evidenceRepository = evidenceRepository;
        this.indicatorRepository = indicatorRepository;
        this.entityNormalizer = entityNormalizer;
        this.ipScopeClassifier = ipScopeClassifier;
        this.objectMapper = objectMapper;
    }

    public record ExtractedIocSummary(
            int totalIndicators,
            int newlyCreated,
            int updated,
            int nonPublicSkipped
    ) {}

    private static final class Accumulator {
        final IndicatorType type;
        final String normalizedValue;
        final String rawValue;
        final boolean publicRoutable;
        final IpScope ipScope;
        int occurrenceCount = 0;
        final Set<UUID> evidenceIds = new LinkedHashSet<>();
        final List<Map<String, Object>> sampleLocations = new ArrayList<>();
        final Set<String> locationKeys = new HashSet<>();
        Instant firstSeen;
        Instant lastSeen;

        Accumulator(IndicatorType type, String normalizedValue, String rawValue, boolean publicRoutable, IpScope ipScope) {
            this.type = type;
            this.normalizedValue = normalizedValue;
            this.rawValue = rawValue.length() > 512 ? rawValue.substring(0, 512) : rawValue;
            this.publicRoutable = publicRoutable;
            this.ipScope = ipScope;
        }

        void recordObservation(ForensicEvent event, String evidenceFileName, String field) {
            occurrenceCount++;
            if (event.getEvidenceId() != null) {
                evidenceIds.add(event.getEvidenceId());
            }
            Instant ts = event.getTimestampUtc();
            if (ts != null) {
                if (firstSeen == null || ts.isBefore(firstSeen)) firstSeen = ts;
                if (lastSeen == null || ts.isAfter(lastSeen)) lastSeen = ts;
            }
            String locKey = event.getId() + "|" + field;
            if (sampleLocations.size() < MAX_SAMPLE_LOCATIONS && locationKeys.add(locKey)) {
                Map<String, Object> loc = new LinkedHashMap<>();
                loc.put("evidenceId", event.getEvidenceId() != null ? event.getEvidenceId().toString() : null);
                loc.put("evidenceFileName", evidenceFileName);
                loc.put("eventId", event.getId() != null ? event.getId().toString() : null);
                loc.put("rawRecordNumber", event.getRawRecordNumber());
                loc.put("field", field);
                sampleLocations.add(loc);
            }
        }
    }

    @Transactional
    public ExtractedIocSummary extractForInvestigation(UUID investigationId) {
        List<ForensicEvent> events = eventRepository.findByInvestigationIdOrderByTimestampUtcAsc(investigationId);
        List<Evidence> evidenceList = evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(investigationId);
        Map<UUID, String> fileNames = new HashMap<>();
        for (Evidence ev : evidenceList) {
            fileNames.put(ev.getId(), ev.getFileName());
        }

        List<ForensicEntity> entities = entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(investigationId);
        Map<String, UUID> entityLookup = new HashMap<>();
        for (ForensicEntity ent : entities) {
            entityLookup.put(ent.getEntityType().name() + "|" + ent.getNormalizedValue(), ent.getId());
        }

        Map<String, Accumulator> discovered = new LinkedHashMap<>();
        for (ForensicEvent event : events) {
            String fileName = fileNames.getOrDefault(event.getEvidenceId(), "evidence");
            collectStructured(discovered, event, fileName, EntityType.IP_ADDRESS, event.getSourceIp(), "source_ip");
            collectStructured(discovered, event, fileName, EntityType.IP_ADDRESS, event.getDestinationIp(), "destination_ip");
            collectStructured(discovered, event, fileName, EntityType.DOMAIN, event.getDomain(), "domain");

            String payload = event.getRawPayload();
            if (StringUtils.hasText(payload)) {
                collectRegex(discovered, event, fileName, payload, IPV4_PATTERN, EntityType.IP_ADDRESS, "raw_payload.ip");
                collectRegex(discovered, event, fileName, payload, EMAIL_PATTERN, EntityType.EMAIL_ADDRESS, "raw_payload.email");
                collectRegex(discovered, event, fileName, payload, URL_PATTERN, EntityType.URL, "raw_payload.url");
                collectRegex(discovered, event, fileName, payload, HEX_HASH_PATTERN, EntityType.FILE_HASH, "raw_payload.hash");
            }
        }

        List<ThreatIndicator> existingList = indicatorRepository.findByInvestigationId(investigationId);
        Map<String, ThreatIndicator> existingByKey = new HashMap<>();
        for (ThreatIndicator ind : existingList) {
            existingByKey.put(ind.getIndicatorType().name() + "|" + ind.getNormalizedValue(), ind);
        }

        int created = 0;
        int updated = 0;
        int nonPublic = 0;
        List<ThreatIndicator> toSave = new ArrayList<>(discovered.size());

        for (Accumulator acc : discovered.values()) {
            String key = acc.type.name() + "|" + acc.normalizedValue;
            ThreatIndicator indicator = existingByKey.get(key);
            if (indicator == null) {
                indicator = new ThreatIndicator(
                        investigationId,
                        acc.type,
                        acc.normalizedValue,
                        acc.rawValue,
                        acc.publicRoutable,
                        acc.ipScope
                );
                created++;
            } else {
                indicator.setPublicRoutable(acc.publicRoutable);
                indicator.setIpScope(acc.ipScope);
                if (!acc.publicRoutable && indicator.getEnrichmentStatus() == EnrichmentStatus.PENDING) {
                    indicator.setEnrichmentStatus(EnrichmentStatus.SKIPPED_NON_PUBLIC);
                }
                updated++;
            }

            if (!acc.publicRoutable) {
                nonPublic++;
            }

            indicator.setOccurrenceCount(acc.occurrenceCount);
            indicator.setEvidenceCount(acc.evidenceIds.size());
            indicator.setSourceEvidenceIds(toJson(acc.evidenceIds.stream().map(UUID::toString).toList()));
            indicator.setSampleLocations(toJson(acc.sampleLocations));
            indicator.setFirstSeenUtc(acc.firstSeen);
            indicator.setLastSeenUtc(acc.lastSeen);
            indicator.setEntityId(resolveEntityId(entityLookup, acc.type, acc.normalizedValue));
            toSave.add(indicator);
        }

        if (!toSave.isEmpty()) {
            indicatorRepository.saveAll(toSave);
        }
        return new ExtractedIocSummary(toSave.size(), created, updated, nonPublic);
    }

    private void collectStructured(
            Map<String, Accumulator> discovered,
            ForensicEvent event,
            String fileName,
            EntityType entityType,
            String rawValue,
            String field
    ) {
        if (!StringUtils.hasText(rawValue)) return;
        registerCandidate(discovered, event, fileName, entityType, rawValue.trim(), field);
    }

    private void collectRegex(
            Map<String, Accumulator> discovered,
            ForensicEvent event,
            String fileName,
            String payload,
            Pattern pattern,
            EntityType entityType,
            String field
    ) {
        Matcher matcher = pattern.matcher(payload);
        while (matcher.find()) {
            registerCandidate(discovered, event, fileName, entityType, matcher.group(1), field);
        }
    }

    private void registerCandidate(
            Map<String, Accumulator> discovered,
            ForensicEvent event,
            String fileName,
            EntityType entityType,
            String rawValue,
            String field
    ) {
        String normalized = entityNormalizer.normalize(entityType, rawValue);
        if (!StringUtils.hasText(normalized) || normalized.length() > 512) {
            return;
        }

        IndicatorType indicatorType = resolveIndicatorType(entityType, normalized);
        if (indicatorType == null) {
            return;
        }

        IpScope ipScope = IpScope.NOT_APPLICABLE;
        boolean publicRoutable = true;

        if (indicatorType == IndicatorType.IP_ADDRESS) {
            ipScope = ipScopeClassifier.classify(normalized);
            publicRoutable = ipScope == IpScope.PUBLIC;
        } else if (indicatorType == IndicatorType.DOMAIN) {
            if (!DOMAIN_PATTERN.matcher(normalized).matches()) {
                return;
            }
            if (ipScopeClassifier.isReservedLocalDomain(normalized)) {
                ipScope = IpScope.RESERVED;
                publicRoutable = false;
            }
        } else if (indicatorType == IndicatorType.URL) {
            if (!isValidHttpUrl(normalized)) {
                return;
            }
            String host = extractHost(normalized);
            if (host == null) {
                return;
            }
            if (ipScopeClassifier.isReservedLocalDomain(host)) {
                ipScope = IpScope.RESERVED;
                publicRoutable = false;
            } else if (isIpLiteral(host)) {
                ipScope = ipScopeClassifier.classify(host);
                publicRoutable = ipScope == IpScope.PUBLIC;
            }
        } else if (indicatorType == IndicatorType.EMAIL_ADDRESS) {
            int at = normalized.indexOf('@');
            if (at <= 0 || at >= normalized.length() - 3) {
                return;
            }
            String domainPart = normalized.substring(at + 1);
            if (ipScopeClassifier.isReservedLocalDomain(domainPart)) {
                ipScope = IpScope.RESERVED;
                publicRoutable = false;
            }
        }

        final boolean isPublic = publicRoutable;
        final IpScope resolvedScope = ipScope;
        String key = indicatorType.name() + "|" + normalized;
        Accumulator acc = discovered.computeIfAbsent(
                key,
                k -> new Accumulator(indicatorType, normalized, rawValue, isPublic, resolvedScope)
        );
        acc.recordObservation(event, fileName, field);
    }

    private IndicatorType resolveIndicatorType(EntityType entityType, String normalized) {
        return switch (entityType) {
            case IP_ADDRESS -> IndicatorType.IP_ADDRESS;
            case DOMAIN -> IndicatorType.DOMAIN;
            case URL -> IndicatorType.URL;
            case EMAIL_ADDRESS -> IndicatorType.EMAIL_ADDRESS;
            case FILE_HASH -> switch (normalized.length()) {
                case 32 -> IndicatorType.FILE_HASH_MD5;
                case 40 -> IndicatorType.FILE_HASH_SHA1;
                case 64 -> IndicatorType.FILE_HASH_SHA256;
                default -> null;
            };
            default -> null;
        };
    }

    private UUID resolveEntityId(Map<String, UUID> lookup, IndicatorType type, String normalized) {
        EntityType mapped = type.isHash() ? EntityType.FILE_HASH : switch (type) {
            case IP_ADDRESS -> EntityType.IP_ADDRESS;
            case DOMAIN -> EntityType.DOMAIN;
            case URL -> EntityType.URL;
            case EMAIL_ADDRESS -> EntityType.EMAIL_ADDRESS;
            default -> null;
        };
        if (mapped == null) return null;
        return lookup.get(mapped.name() + "|" + normalized);
    }

    private boolean isValidHttpUrl(String value) {
        try {
            URI uri = URI.create(value);
            String scheme = uri.getScheme();
            return scheme != null
                    && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                    && StringUtils.hasText(uri.getHost());
        } catch (Exception ex) {
            return false;
        }
    }

    private String extractHost(String url) {
        try {
            String host = URI.create(url).getHost();
            return host != null ? host.toLowerCase(Locale.ROOT) : null;
        } catch (Exception ex) {
            return null;
        }
    }

    private boolean isIpLiteral(String host) {
        return host.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$") || host.contains(":");
    }

    private String toJson(Object value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            return "[]";
        }
    }
}
