package com.tracenet.service.threatintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.config.ThreatIntelProperties;
import com.tracenet.domain.threatintel.IndicatorType;
import com.tracenet.domain.threatintel.IntelVerdict;
import com.tracenet.domain.threatintel.ProviderResponseStatus;
import com.tracenet.service.threatintel.provider.*;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.math.BigDecimal;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

class ThreatIntelProvidersTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void returnsNotConfiguredWhenApiKeyMissing() {
        ThreatIntelProperties props = new ThreatIntelProperties();
        AbuseIpDbProvider provider = new AbuseIpDbProvider(props, objectMapper);
        ProviderLookupResult result = provider.lookup(IndicatorType.IP_ADDRESS, "1.1.1.1");
        assertThat(result.status()).isEqualTo(ProviderResponseStatus.NOT_CONFIGURED);
        assertThat(result.verdict()).isEqualTo(IntelVerdict.UNKNOWN);
        assertThat(result.reputationScore()).isNull();
    }

    @Test
    void abuseIpDbMapsHighScoreAndNoDataAndRedactsCredentialsOnError() {
        ThreatIntelProperties props = new ThreatIntelProperties();
        props.getAbuseipdb().setApiKey("super-secret-abuse-key");

        RestClient.Builder builder = RestClient.builder().baseUrl("https://api.abuseipdb.com");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        AbuseIpDbProvider provider = new AbuseIpDbProvider(props, objectMapper, builder.build());

        server.expect(requestTo("https://api.abuseipdb.com/api/v2/check?ipAddress=1.2.3.4&maxAgeInDays=90"))
                .andExpect(method(HttpMethod.GET))
                .andExpect(header("Key", "super-secret-abuse-key"))
                .andRespond(withSuccess("""
                        {"data":{"abuseConfidenceScore":92,"totalReports":41,"numDistinctUsers":18,"isWhitelisted":false,"isTor":true,"countryCode":"NL","usageType":"Data Center/Web Hosting/Transit"}}
                        """, MediaType.APPLICATION_JSON));

        ProviderLookupResult malicious = provider.lookup(IndicatorType.IP_ADDRESS, "1.2.3.4");
        assertThat(malicious.status()).isEqualTo(ProviderResponseStatus.SUCCESS);
        assertThat(malicious.verdict()).isEqualTo(IntelVerdict.MALICIOUS);
        assertThat(malicious.reputationScore()).isEqualTo(92);
        assertThat(malicious.confidenceScore()).isEqualByComparingTo("0.92");
        assertThat(malicious.tags()).contains("tor-exit");

        server.reset();
        server.expect(requestTo("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.4.4&maxAgeInDays=90"))
                .andRespond(withSuccess("""
                        {"data":{"abuseConfidenceScore":0,"totalReports":0,"isWhitelisted":false}}
                        """, MediaType.APPLICATION_JSON));

        ProviderLookupResult noData = provider.lookup(IndicatorType.IP_ADDRESS, "8.8.4.4");
        assertThat(noData.status()).isEqualTo(ProviderResponseStatus.NO_DATA);
        assertThat(noData.verdict()).isEqualTo(IntelVerdict.NO_INTELLIGENCE);
        assertThat(noData.confidenceScore()).isNull();

        server.reset();
        server.expect(requestTo("https://api.abuseipdb.com/api/v2/check?ipAddress=4.4.4.4&maxAgeInDays=90"))
                .andRespond(withStatus(HttpStatus.UNAUTHORIZED));

        ProviderLookupResult unauth = provider.lookup(IndicatorType.IP_ADDRESS, "4.4.4.4");
        assertThat(unauth.status()).isEqualTo(ProviderResponseStatus.ERROR);
        assertThat(unauth.transientFailure()).isFalse();
        assertThat(unauth.errorMessage()).doesNotContain("super-secret-abuse-key");
    }

    @Test
    void alienVaultOtxExtractsMitreAndMalwareWithoutFabricatingConfidence() {
        ThreatIntelProperties props = new ThreatIntelProperties();
        props.getAlienvaultOtx().setApiKey("otx-test-key");

        RestClient.Builder builder = RestClient.builder().baseUrl("https://otx.alienvault.com");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        AlienVaultOtxProvider provider = new AlienVaultOtxProvider(props, objectMapper, builder.build());

        server.expect(requestTo("https://otx.alienvault.com/api/v1/indicators/domain/evil.example.xyz/general"))
                .andExpect(header("X-OTX-API-KEY", "otx-test-key"))
                .andRespond(withSuccess("""
                        {"pulse_info":{"count":2,"pulses":[{"tags":["cobalt-strike","c2"],"malware_families":[{"display_name":"Beacon"}],"attack_ids":[{"id":"T1071.001"}],"created":"2026-10-01T00:00:00","modified":"2026-11-01T00:00:00"}]}}
                        """, MediaType.APPLICATION_JSON));

        ProviderLookupResult res = provider.lookup(IndicatorType.DOMAIN, "evil.example.xyz");
        assertThat(res.status()).isEqualTo(ProviderResponseStatus.SUCCESS);
        assertThat(res.verdict()).isEqualTo(IntelVerdict.SUSPICIOUS);
        assertThat(res.confidenceScore()).isNull(); // never fabricated
        assertThat(res.reputationScore()).isNull();
        assertThat(res.mitreTechniques()).containsExactly("T1071.001");
        assertThat(res.malwareFamilies()).containsExactly("beacon");
    }

    @Test
    void urlHausHandlesOkAndNoResultsAndVirusTotalMapsMultiEngineAnd429() {
        ThreatIntelProperties props = new ThreatIntelProperties();
        props.getUrlhaus().setApiKey("uh-test-key");
        props.getVirustotal().setApiKey("vt-test-key");

        RestClient.Builder uhBuilder = RestClient.builder().baseUrl("https://urlhaus-api.abuse.ch");
        MockRestServiceServer uhServer = MockRestServiceServer.bindTo(uhBuilder).build();
        UrlHausProvider uhProvider = new UrlHausProvider(props, objectMapper, uhBuilder.build());

        uhServer.expect(requestTo("https://urlhaus-api.abuse.ch/v1/host/"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(header("Auth-Key", "uh-test-key"))
                .andRespond(withSuccess("""
                        {"query_status":"ok","id":"123","threat":"malware_download","tags":["elf","mirai"],"firstseen":"2026-10-12 08:00:00 UTC"}
                        """, MediaType.APPLICATION_JSON));

        ProviderLookupResult uhOk = uhProvider.lookup(IndicatorType.DOMAIN, "drop.bad.net");
        assertThat(uhOk.status()).isEqualTo(ProviderResponseStatus.SUCCESS);
        assertThat(uhOk.verdict()).isEqualTo(IntelVerdict.MALICIOUS);
        assertThat(uhOk.confidenceScore()).isNull();

        uhServer.reset();
        uhServer.expect(requestTo("https://urlhaus-api.abuse.ch/v1/host/"))
                .andRespond(withSuccess("""
                        {"query_status":"no_results"}
                        """, MediaType.APPLICATION_JSON));
        assertThat(uhProvider.lookup(IndicatorType.DOMAIN, "unknown.test.org").status())
                .isEqualTo(ProviderResponseStatus.NO_DATA);

        RestClient.Builder vtBuilder = RestClient.builder().baseUrl("https://www.virustotal.com");
        MockRestServiceServer vtServer = MockRestServiceServer.bindTo(vtBuilder).build();
        VirusTotalProvider vtProvider = new VirusTotalProvider(props, objectMapper, vtBuilder.build());

        vtServer.expect(requestTo("https://www.virustotal.com/api/v3/files/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
                .andExpect(header("x-apikey", "vt-test-key"))
                .andRespond(withSuccess("""
                        {"data":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","attributes":{"last_analysis_stats":{"malicious":15,"suspicious":2,"harmless":0,"undetected":43},"tags":["peexe"],"popular_threat_classification":{"suggested_threat_label":"trojan.agent"}}}}
                        """, MediaType.APPLICATION_JSON));

        ProviderLookupResult vtRes = vtProvider.lookup(IndicatorType.FILE_HASH_MD5, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assertThat(vtRes.status()).isEqualTo(ProviderResponseStatus.SUCCESS);
        assertThat(vtRes.verdict()).isEqualTo(IntelVerdict.MALICIOUS);
        assertThat(vtRes.reputationScore()).isEqualTo(27);
        assertThat(vtRes.confidenceScore()).isEqualByComparingTo("1.00");

        vtServer.reset();
        vtServer.expect(requestTo("https://www.virustotal.com/api/v3/domains/example.org"))
                .andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS));
        ProviderLookupResult vt429 = vtProvider.lookup(IndicatorType.DOMAIN, "example.org");
        assertThat(vt429.status()).isEqualTo(ProviderResponseStatus.RATE_LIMITED);
        assertThat(vt429.transientFailure()).isFalse();
    }

    @Test
    void executionGuardHandlesRetriesCircuitBreakerRateLimitAndConcurrentDeduplication() throws Exception {
        ThreatIntelProperties props = new ThreatIntelProperties();
        props.setMaxRetries(1);
        props.setRetryBackoffMs(0L);
        props.setCircuitBreakerFailureThreshold(2);
        props.setCircuitBreakerOpenSeconds(60L);

        ProviderExecutionGuard guard = new ProviderExecutionGuard(props);
        AtomicInteger calls = new AtomicInteger(0);

        ThreatIntelProvider flaky = new ThreatIntelProvider() {
            @Override public String providerName() { return "FLAKY"; }
            @Override public boolean isEnabled() { return true; }
            @Override public boolean isConfigured() { return true; }
            @Override public BigDecimal sourceReliability() { return new BigDecimal("0.80"); }
            @Override public int rateLimitPerMinute() { return 10; }
            @Override public Set<IndicatorType> supportedTypes() { return Set.of(IndicatorType.IP_ADDRESS); }
            @Override public ProviderLookupResult lookup(IndicatorType type, String value) {
                calls.incrementAndGet();
                return ProviderLookupResult.failure("FLAKY", ProviderResponseStatus.TIMEOUT,
                        sourceReliability(), "Timed out", true);
            }
        };

        // 1st execution: 1 initial + 1 retry = 2 calls, consecutiveFailures=1
        guard.execute(flaky, IndicatorType.IP_ADDRESS, "1.1.1.1");
        assertThat(calls.get()).isEqualTo(2);
        assertThat(guard.getCircuitState("FLAKY")).isEqualTo(ProviderExecutionGuard.CircuitState.CLOSED);

        // 2nd execution: triggers circuit breaker OPEN
        guard.execute(flaky, IndicatorType.IP_ADDRESS, "1.1.1.2");
        assertThat(guard.getCircuitState("FLAKY")).isEqualTo(ProviderExecutionGuard.CircuitState.OPEN);

        // 3rd execution: short-circuited without calling provider
        ProviderLookupResult blocked = guard.execute(flaky, IndicatorType.IP_ADDRESS, "1.1.1.3");
        assertThat(blocked.errorMessage()).contains("circuit breaker");
        assertThat(calls.get()).isEqualTo(4);

        // Concurrent in-flight deduplication test
        AtomicInteger slowCalls = new AtomicInteger(0);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        ThreatIntelProvider slow = new ThreatIntelProvider() {
            @Override public String providerName() { return "SLOW"; }
            @Override public boolean isEnabled() { return true; }
            @Override public boolean isConfigured() { return true; }
            @Override public BigDecimal sourceReliability() { return new BigDecimal("0.90"); }
            @Override public int rateLimitPerMinute() { return 10; }
            @Override public Set<IndicatorType> supportedTypes() { return Set.of(IndicatorType.IP_ADDRESS); }
            @Override public ProviderLookupResult lookup(IndicatorType type, String value) {
                slowCalls.incrementAndGet();
                entered.countDown();
                try { release.await(2, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                return ProviderLookupResult.noData("SLOW", sourceReliability(), "ref-1");
            }
        };

        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<ProviderLookupResult> f1 = pool.submit(() -> guard.execute(slow, IndicatorType.IP_ADDRESS, "9.9.9.9"));
        entered.await(2, TimeUnit.SECONDS);
        Future<ProviderLookupResult> f2 = pool.submit(() -> guard.execute(slow, IndicatorType.IP_ADDRESS, "9.9.9.9"));
        Thread.sleep(50);
        release.countDown();
        assertThat(f1.get(2, TimeUnit.SECONDS).status()).isEqualTo(ProviderResponseStatus.NO_DATA);
        assertThat(f2.get(2, TimeUnit.SECONDS).status()).isEqualTo(ProviderResponseStatus.NO_DATA);
        assertThat(slowCalls.get()).isEqualTo(1);
        pool.shutdownNow();
    }
}
