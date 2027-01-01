package com.tracenet.service.threatintel;

import com.tracenet.domain.threatintel.*;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.List;

/**
 * Transparently aggregates external provider results for an indicator without
 * blindly summing reputation scores or converting missing data into a clean verdict.
 */
@Component
public class ThreatIntelAggregationService {

    public record AggregationOutcome(
            IntelVerdict verdict,
            BigDecimal aggregateConfidence,
            boolean hasConflict,
            EnrichmentStatus enrichmentStatus,
            String rationale
    ) {}

    public AggregationOutcome aggregate(
            ThreatIndicator indicator,
            List<ThreatIntelEnrichment> enrichments,
            Instant now
    ) {
        if (!indicator.isPublicRoutable()) {
            return new AggregationOutcome(
                    IntelVerdict.UNKNOWN,
                    null,
                    false,
                    EnrichmentStatus.SKIPPED_NON_PUBLIC,
                    "Skipped external lookup: indicator is non-public/reserved (" + indicator.getIpScope() + ")."
            );
        }

        if (enrichments == null || enrichments.isEmpty()) {
            return new AggregationOutcome(
                    IntelVerdict.UNKNOWN,
                    null,
                    false,
                    EnrichmentStatus.PENDING,
                    "No external intelligence lookups have been executed yet."
            );
        }

        int configuredAttempts = 0;
        int successful = 0;
        int noData = 0;
        int notConfigured = 0;
        int failures = 0;

        int maliciousCount = 0;
        int suspiciousCount = 0;
        int benignCount = 0;
        int inconclusiveCount = 0;

        BigDecimal weightedConfidenceNumerator = BigDecimal.ZERO;
        BigDecimal weightedConfidenceDenominator = BigDecimal.ZERO;
        BigDecimal maliciousWeight = BigDecimal.ZERO;
        BigDecimal benignWeight = BigDecimal.ZERO;

        for (ThreatIntelEnrichment e : enrichments) {
            ProviderResponseStatus rs = e.getResponseStatus();
            if (rs == ProviderResponseStatus.SKIPPED_NON_PUBLIC) {
                continue;
            }
            if (rs == ProviderResponseStatus.NOT_CONFIGURED) {
                notConfigured++;
                continue;
            }
            configuredAttempts++;
            switch (rs) {
                case SUCCESS -> {
                    successful++;
                    BigDecimal reliability = e.getSourceReliability() != null
                            ? e.getSourceReliability()
                            : new BigDecimal("0.70");

                    if (e.getConfidenceScore() != null) {
                        weightedConfidenceNumerator = weightedConfidenceNumerator.add(
                                e.getConfidenceScore().multiply(reliability)
                        );
                        weightedConfidenceDenominator = weightedConfidenceDenominator.add(reliability);
                    }

                    switch (e.getVerdict()) {
                        case MALICIOUS -> {
                            maliciousCount++;
                            maliciousWeight = maliciousWeight.add(reliability);
                        }
                        case SUSPICIOUS -> {
                            suspiciousCount++;
                            maliciousWeight = maliciousWeight.add(reliability.multiply(new BigDecimal("0.6")));
                        }
                        case BENIGN -> {
                            benignCount++;
                            benignWeight = benignWeight.add(reliability);
                        }
                        default -> inconclusiveCount++;
                    }
                }
                case NO_DATA -> noData++;
                case RATE_LIMITED, TIMEOUT, ERROR -> failures++;
                default -> {}
            }
        }

        EnrichmentStatus status;
        if (configuredAttempts == 0 && notConfigured > 0) {
            status = EnrichmentStatus.NOT_CONFIGURED;
            return new AggregationOutcome(
                    IntelVerdict.UNKNOWN,
                    null,
                    false,
                    status,
                    "All applicable threat intelligence providers lack configured API credentials."
            );
        } else if (failures > 0 && (successful > 0 || noData > 0)) {
            status = EnrichmentStatus.PARTIAL;
        } else if (failures > 0 && successful == 0 && noData == 0) {
            status = EnrichmentStatus.FAILED;
        } else {
            status = EnrichmentStatus.COMPLETED;
        }

        BigDecimal aggConfidence = weightedConfidenceDenominator.compareTo(BigDecimal.ZERO) > 0
                ? weightedConfidenceNumerator.divide(weightedConfidenceDenominator, 2, RoundingMode.HALF_UP)
                : null;

        boolean hasConflict = (maliciousCount > 0 && benignCount > 0)
                || (suspiciousCount > 0 && benignCount > 0);

        if (hasConflict) {
            return new AggregationOutcome(
                    IntelVerdict.CONFLICTING,
                    aggConfidence,
                    true,
                    status,
                    "Conflicting external verdicts: " + maliciousCount + " malicious, "
                            + suspiciousCount + " suspicious, " + benignCount + " benign. Manual verification required."
            );
        }
        if (maliciousCount > 0) {
            return new AggregationOutcome(
                    IntelVerdict.MALICIOUS,
                    aggConfidence,
                    false,
                    status,
                    "Reported malicious by " + maliciousCount + " provider(s)"
                            + (suspiciousCount > 0 ? " and suspicious by " + suspiciousCount : "")
                            + ". External reputation does not alone confirm local compromise."
            );
        }
        if (suspiciousCount > 0) {
            return new AggregationOutcome(
                    IntelVerdict.SUSPICIOUS,
                    aggConfidence,
                    false,
                    status,
                    "Reported suspicious by " + suspiciousCount + " provider(s). Correlate with observed local events."
            );
        }
        if (benignCount > 0 && inconclusiveCount == 0) {
            return new AggregationOutcome(
                    IntelVerdict.BENIGN,
                    aggConfidence,
                    false,
                    status,
                    "Reported benign by " + benignCount + " provider(s); absence of threat flags is not proof of safety."
            );
        }
        if (inconclusiveCount > 0) {
            return new AggregationOutcome(
                    IntelVerdict.INCONCLUSIVE,
                    aggConfidence,
                    false,
                    status,
                    "Providers returned inconclusive or low-signal records (" + inconclusiveCount + ")."
            );
        }
        if (noData > 0) {
            return new AggregationOutcome(
                    IntelVerdict.NO_INTELLIGENCE,
                    null,
                    false,
                    status,
                    "Queried " + noData + " provider(s), none held records for this indicator (not a benign verdict)."
            );
        }
        return new AggregationOutcome(
                IntelVerdict.UNKNOWN,
                null,
                false,
                status,
                "Enrichment did not complete with usable provider data."
        );
    }
}
