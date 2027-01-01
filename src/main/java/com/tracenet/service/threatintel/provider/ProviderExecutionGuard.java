package com.tracenet.service.threatintel.provider;

import com.tracenet.config.ThreatIntelProperties;
import com.tracenet.domain.threatintel.IndicatorType;
import com.tracenet.domain.threatintel.ProviderResponseStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wraps external threat intelligence provider calls with:
 * - In-flight concurrent deduplication per (provider, type, normalizedValue)
 * - Sliding-window per-provider rate limiting
 * - Circuit breaker (CLOSED / OPEN / HALF_OPEN)
 * - Bounded retries with exponential backoff strictly for transient failures
 */
@Component
public class ProviderExecutionGuard {

    private static final Logger log = LoggerFactory.getLogger(ProviderExecutionGuard.class);

    public enum CircuitState {
        CLOSED,
        OPEN,
        HALF_OPEN
    }

    private static final class ProviderCircuit {
        final AtomicInteger consecutiveFailures = new AtomicInteger(0);
        volatile Instant openedUntil = null;
        final Deque<Instant> recentRequests = new ArrayDeque<>();
    }

    private final ThreatIntelProperties properties;
    private final Map<String, ProviderCircuit> circuits = new ConcurrentHashMap<>();
    private final Map<String, CompletableFuture<ProviderLookupResult>> inFlight = new ConcurrentHashMap<>();

    public ProviderExecutionGuard(ThreatIntelProperties properties) {
        this.properties = properties;
    }

    public CircuitState getCircuitState(String providerName) {
        ProviderCircuit circuit = circuits.get(providerName);
        if (circuit == null || circuit.openedUntil == null) {
            return CircuitState.CLOSED;
        }
        return Instant.now().isBefore(circuit.openedUntil) ? CircuitState.OPEN : CircuitState.HALF_OPEN;
    }

    public ProviderLookupResult execute(
            ThreatIntelProvider provider,
            IndicatorType type,
            String normalizedValue
    ) {
        String key = provider.providerName() + "|" + type.name() + "|" + normalizedValue;
        CompletableFuture<ProviderLookupResult> created = new CompletableFuture<>();
        CompletableFuture<ProviderLookupResult> existing = inFlight.putIfAbsent(key, created);
        if (existing != null) {
            try {
                return existing.join();
            } catch (Exception ex) {
                return ProviderLookupResult.failure(
                        provider.providerName(),
                        ProviderResponseStatus.ERROR,
                        provider.sourceReliability(),
                        "Concurrent provider lookup failed",
                        true
                );
            }
        }

        try {
            ProviderLookupResult result = executeWithResilience(provider, type, normalizedValue);
            created.complete(result);
            return result;
        } catch (Exception ex) {
            ProviderLookupResult fail = ProviderLookupResult.failure(
                    provider.providerName(),
                    ProviderResponseStatus.ERROR,
                    provider.sourceReliability(),
                    HttpResponseSanitizer.sanitizeError(ex.getMessage(), null),
                    false
            );
            created.complete(fail);
            return fail;
        } finally {
            inFlight.remove(key, created);
        }
    }

    private ProviderLookupResult executeWithResilience(
            ThreatIntelProvider provider,
            IndicatorType type,
            String normalizedValue
    ) {
        String name = provider.providerName();
        ProviderCircuit circuit = circuits.computeIfAbsent(name, k -> new ProviderCircuit());

        CircuitState state = getCircuitState(name);
        if (state == CircuitState.OPEN) {
            return ProviderLookupResult.failure(
                    name,
                    ProviderResponseStatus.ERROR,
                    provider.sourceReliability(),
                    "Provider circuit breaker is temporarily open after repeated failures.",
                    true
            );
        }

        if (!acquireRateLimitSlot(circuit, provider.rateLimitPerMinute())) {
            return ProviderLookupResult.failure(
                    name,
                    ProviderResponseStatus.RATE_LIMITED,
                    provider.sourceReliability(),
                    "Provider rate limit budget exhausted for this minute.",
                    false
            );
        }

        int maxAttempts = Math.max(1, 1 + Math.max(0, properties.getMaxRetries()));
        ProviderLookupResult lastResult = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            lastResult = provider.lookup(type, normalizedValue);
            if (!lastResult.transientFailure()) {
                if (lastResult.status() == ProviderResponseStatus.SUCCESS
                        || lastResult.status() == ProviderResponseStatus.NO_DATA) {
                    resetCircuit(circuit);
                }
                return lastResult;
            }
            if (attempt < maxAttempts) {
                sleepBackoff(attempt);
            }
        }

        recordTransientFailure(name, circuit);
        return lastResult != null
                ? lastResult
                : ProviderLookupResult.failure(name, ProviderResponseStatus.ERROR, provider.sourceReliability(),
                "Provider lookup failed", true);
    }

    private boolean acquireRateLimitSlot(ProviderCircuit circuit, int limitPerMinute) {
        int safeLimit = Math.max(1, limitPerMinute);
        Instant now = Instant.now();
        Instant cutoff = now.minusSeconds(60);
        synchronized (circuit.recentRequests) {
            while (!circuit.recentRequests.isEmpty() && circuit.recentRequests.peekFirst().isBefore(cutoff)) {
                circuit.recentRequests.pollFirst();
            }
            if (circuit.recentRequests.size() >= safeLimit) {
                return false;
            }
            circuit.recentRequests.addLast(now);
            return true;
        }
    }

    private void recordTransientFailure(String providerName, ProviderCircuit circuit) {
        int failures = circuit.consecutiveFailures.incrementAndGet();
        if (failures >= Math.max(1, properties.getCircuitBreakerFailureThreshold())) {
            circuit.openedUntil = Instant.now().plusSeconds(Math.max(5L, properties.getCircuitBreakerOpenSeconds()));
            log.warn("Threat intel circuit breaker OPENED for provider {} after {} consecutive transient failures",
                    providerName, failures);
        }
    }

    private void resetCircuit(ProviderCircuit circuit) {
        circuit.consecutiveFailures.set(0);
        circuit.openedUntil = null;
    }

    private void sleepBackoff(int attempt) {
        long base = Math.max(0L, properties.getRetryBackoffMs());
        if (base == 0L) return;
        long delay = Math.min(5_000L, base * (1L << (attempt - 1)));
        try {
            Thread.sleep(delay);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }
}
