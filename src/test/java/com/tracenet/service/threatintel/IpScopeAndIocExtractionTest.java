package com.tracenet.service.threatintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.threatintel.*;
import com.tracenet.service.analysis.EntityNormalizer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class IpScopeAndIocExtractionTest {

    @Mock private ForensicEventRepository eventRepository;
    @Mock private ForensicEntityRepository entityRepository;
    @Mock private EvidenceRepository evidenceRepository;
    @Mock private ThreatIndicatorRepository indicatorRepository;

    private final IpScopeClassifier classifier = new IpScopeClassifier();

    @Test
    void classifiesPublicPrivateLoopbackLinkLocalAndReservedIps() {
        assertThat(classifier.classify("8.8.8.8")).isEqualTo(IpScope.PUBLIC);
        assertThat(classifier.classify("2606:4700:4700::1111")).isEqualTo(IpScope.PUBLIC);

        assertThat(classifier.classify("10.10.1.5")).isEqualTo(IpScope.PRIVATE);
        assertThat(classifier.classify("172.16.4.12")).isEqualTo(IpScope.PRIVATE);
        assertThat(classifier.classify("192.168.1.25")).isEqualTo(IpScope.PRIVATE);
        assertThat(classifier.classify("100.64.10.2")).isEqualTo(IpScope.PRIVATE);
        assertThat(classifier.classify("fd00::1")).isEqualTo(IpScope.PRIVATE);

        assertThat(classifier.classify("127.0.0.1")).isEqualTo(IpScope.LOOPBACK);
        assertThat(classifier.classify("::1")).isEqualTo(IpScope.LOOPBACK);

        assertThat(classifier.classify("169.254.1.10")).isEqualTo(IpScope.LINK_LOCAL);
        assertThat(classifier.classify("fe80::1")).isEqualTo(IpScope.LINK_LOCAL);

        assertThat(classifier.classify("203.0.113.45")).isEqualTo(IpScope.RESERVED);
        assertThat(classifier.classify("198.51.100.77")).isEqualTo(IpScope.RESERVED);
        assertThat(classifier.classify("192.0.2.10")).isEqualTo(IpScope.RESERVED);
        assertThat(classifier.classify("2001:db8::1")).isEqualTo(IpScope.RESERVED);
        assertThat(classifier.classify("224.0.0.1")).isEqualTo(IpScope.RESERVED);

        assertThat(classifier.isReservedLocalDomain("host.internal")).isTrue();
        assertThat(classifier.isReservedLocalDomain("telemetry-sync.example.net")).isTrue();
        assertThat(classifier.isReservedLocalDomain("c2-panel.attacker.org")).isFalse();
    }

    @Test
    @SuppressWarnings("unchecked")
    void extractsNormalizesDeduplicatesAndPreservesEvidenceProvenance() {
        UUID invId = UUID.randomUUID();
        UUID evId = UUID.randomUUID();
        Evidence evidence = new Evidence();
        evidence.setId(evId);
        evidence.setInvestigationId(invId);
        evidence.setFileName("proxy.jsonl");
        evidence.setFileType(EvidenceFileType.JSON);

        String sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        String md5 = "d41d8cd98f00b204e9800998ecf8427e";

        ForensicEvent e1 = buildEvent(invId, evId, 1, "1.1.1.1", "10.0.0.5", "BAD-HOST.evil-c2.org.",
                "Dropped hash " + sha256.toUpperCase(Locale.ROOT) + " from hxxps://bad-host.evil-c2[.]org/stage.bin");
        ForensicEvent e2 = buildEvent(invId, evId, 2, "1.1.1.1", "203.0.113.45", "bad-host.evil-c2.org",
                "MD5=" + md5 + " invalid=999.999.999.999 contact=ops@evil-c2.org");

        when(eventRepository.findByInvestigationIdOrderByTimestampUtcAsc(invId)).thenReturn(List.of(e1, e2));
        when(evidenceRepository.findByInvestigationIdOrderByUploadedAtDesc(invId)).thenReturn(List.of(evidence));
        when(entityRepository.findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId)).thenReturn(List.of());
        when(indicatorRepository.findByInvestigationId(invId)).thenReturn(List.of());
        when(indicatorRepository.saveAll(any())).thenAnswer(inv -> inv.getArgument(0));

        IocExtractionService service = new IocExtractionService(
                eventRepository,
                entityRepository,
                evidenceRepository,
                indicatorRepository,
                new EntityNormalizer(),
                classifier,
                new ObjectMapper()
        );

        IocExtractionService.ExtractedIocSummary summary = service.extractForInvestigation(invId);

        ArgumentCaptor<List<ThreatIndicator>> captor = ArgumentCaptor.forClass(List.class);
        verify(indicatorRepository).saveAll(captor.capture());
        List<ThreatIndicator> saved = captor.getValue();

        assertThat(summary.newlyCreated()).isEqualTo(saved.size());
        assertThat(summary.nonPublicSkipped()).isEqualTo(2); // 10.0.0.5 + 203.0.113.45

        assertThat(saved).anySatisfy(ind -> {
            assertThat(ind.getIndicatorType()).isEqualTo(IndicatorType.IP_ADDRESS);
            assertThat(ind.getNormalizedValue()).isEqualTo("1.1.1.1");
            assertThat(ind.isPublicRoutable()).isTrue();
            assertThat(ind.getOccurrenceCount()).isEqualTo(2);
            assertThat(ind.getEvidenceCount()).isEqualTo(1);
            assertThat(ind.getSampleLocations()).contains("proxy.jsonl");
            assertThat(ind.getOriginClassification()).isEqualTo(IntelligenceOrigin.OBSERVED);
        });

        assertThat(saved).anySatisfy(ind -> {
            assertThat(ind.getNormalizedValue()).isEqualTo("10.0.0.5");
            assertThat(ind.isPublicRoutable()).isFalse();
            assertThat(ind.getEnrichmentStatus()).isEqualTo(EnrichmentStatus.SKIPPED_NON_PUBLIC);
        });

        assertThat(saved).anySatisfy(ind -> {
            assertThat(ind.getNormalizedValue()).isEqualTo("203.0.113.45");
            assertThat(ind.isPublicRoutable()).isFalse();
            assertThat(ind.getIpScope()).isEqualTo(IpScope.RESERVED);
        });

        assertThat(saved).anySatisfy(ind -> {
            assertThat(ind.getIndicatorType()).isEqualTo(IndicatorType.FILE_HASH_SHA256);
            assertThat(ind.getNormalizedValue()).isEqualTo(sha256);
        });

        assertThat(saved).anySatisfy(ind -> {
            assertThat(ind.getIndicatorType()).isEqualTo(IndicatorType.FILE_HASH_MD5);
            assertThat(ind.getNormalizedValue()).isEqualTo(md5);
        });

        assertThat(saved).noneMatch(ind -> ind.getNormalizedValue().contains("999"));
    }

    private ForensicEvent buildEvent(
            UUID invId, UUID evId, int recNo,
            String srcIp, String dstIp, String domain, String rawPayload
    ) {
        ForensicEvent ev = new ForensicEvent();
        ev.setId(UUID.randomUUID());
        ev.setInvestigationId(invId);
        ev.setEvidenceId(evId);
        ev.setRawRecordNumber(recNo);
        ev.setTimestampUtc(Instant.parse("2026-12-30T10:00:00Z").plusSeconds(recNo));
        ev.setCategory(EventCategory.NETWORK);
        ev.setSeverity(EventSeverity.MEDIUM);
        ev.setOutcome(EventOutcome.SUCCESS);
        ev.setSourceIp(srcIp);
        ev.setDestinationIp(dstIp);
        ev.setDomain(domain);
        ev.setRawPayload(rawPayload);
        return ev;
    }
}
