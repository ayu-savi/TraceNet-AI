package com.tracenet.service.threatintel;

import com.tracenet.domain.threatintel.*;
import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ThreatIntelAggregationServiceTest {

    private final ThreatIntelAggregationService service = new ThreatIntelAggregationService();

    @Test
    void detectsProviderConflictAndWeightsSuppliedConfidence() {
        ThreatIndicator ind = new ThreatIndicator();
        ind.setPublicRoutable(true);

        ThreatIntelEnrichment malicious = enrichment("ABUSEIPDB", ProviderResponseStatus.SUCCESS,
                IntelVerdict.MALICIOUS, new BigDecimal("0.90"), new BigDecimal("0.85"));
        ThreatIntelEnrichment benign = enrichment("VIRUSTOTAL", ProviderResponseStatus.SUCCESS,
                IntelVerdict.BENIGN, new BigDecimal("0.70"), new BigDecimal("0.90"));

        ThreatIntelAggregationService.AggregationOutcome outcome =
                service.aggregate(ind, List.of(malicious, benign), Instant.now());

        assertThat(outcome.verdict()).isEqualTo(IntelVerdict.CONFLICTING);
        assertThat(outcome.hasConflict()).isTrue();
        assertThat(outcome.enrichmentStatus()).isEqualTo(EnrichmentStatus.COMPLETED);
        assertThat(outcome.aggregateConfidence()).isNotNull();
        assertThat(outcome.rationale()).contains("Conflicting");
    }

    @Test
    void neverConvertsNoDataOrUnconfiguredIntoBenignOrFabricatedConfidence() {
        ThreatIndicator ind = new ThreatIndicator();
        ind.setPublicRoutable(true);

        ThreatIntelEnrichment noData = enrichment("OTX", ProviderResponseStatus.NO_DATA,
                IntelVerdict.NO_INTELLIGENCE, null, new BigDecimal("0.75"));

        ThreatIntelAggregationService.AggregationOutcome noIntel =
                service.aggregate(ind, List.of(noData), Instant.now());
        assertThat(noIntel.verdict()).isEqualTo(IntelVerdict.NO_INTELLIGENCE);
        assertThat(noIntel.aggregateConfidence()).isNull();
        assertThat(noIntel.rationale()).contains("not a benign verdict");

        ThreatIntelEnrichment notCfg = enrichment("ABUSEIPDB", ProviderResponseStatus.NOT_CONFIGURED,
                IntelVerdict.UNKNOWN, null, new BigDecimal("0.85"));
        ThreatIntelAggregationService.AggregationOutcome cfgOutcome =
                service.aggregate(ind, List.of(notCfg), Instant.now());
        assertThat(cfgOutcome.enrichmentStatus()).isEqualTo(EnrichmentStatus.NOT_CONFIGURED);
        assertThat(cfgOutcome.verdict()).isEqualTo(IntelVerdict.UNKNOWN);
    }

    @Test
    void marksPartialWhenOneProviderFailsAndAnotherSucceeds() {
        ThreatIndicator ind = new ThreatIndicator();
        ind.setPublicRoutable(true);

        ThreatIntelEnrichment ok = enrichment("OTX", ProviderResponseStatus.SUCCESS,
                IntelVerdict.SUSPICIOUS, null, new BigDecimal("0.75"));
        ThreatIntelEnrichment fail = enrichment("VIRUSTOTAL", ProviderResponseStatus.TIMEOUT,
                IntelVerdict.UNKNOWN, null, new BigDecimal("0.90"));

        ThreatIntelAggregationService.AggregationOutcome outcome =
                service.aggregate(ind, List.of(ok, fail), Instant.now());

        assertThat(outcome.verdict()).isEqualTo(IntelVerdict.SUSPICIOUS);
        assertThat(outcome.enrichmentStatus()).isEqualTo(EnrichmentStatus.PARTIAL);
        assertThat(outcome.aggregateConfidence()).isNull();
    }

    private ThreatIntelEnrichment enrichment(
            String provider,
            ProviderResponseStatus status,
            IntelVerdict verdict,
            BigDecimal confidence,
            BigDecimal reliability
    ) {
        ThreatIntelEnrichment e = new ThreatIntelEnrichment();
        e.setProviderName(provider);
        e.setResponseStatus(status);
        e.setVerdict(verdict);
        e.setConfidenceScore(confidence);
        e.setSourceReliability(reliability);
        e.setRetrievedAt(Instant.now());
        e.setExpiresAt(Instant.now().plusSeconds(3600));
        return e;
    }
}
