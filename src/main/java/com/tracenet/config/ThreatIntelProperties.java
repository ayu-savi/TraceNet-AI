package com.tracenet.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.math.BigDecimal;

@ConfigurationProperties(prefix = "tracenet.threat-intel")
public class ThreatIntelProperties {

    private boolean enabled = true;
    private boolean autoEnrichOnIngestion = false;
    private int cacheTtlMinutes = 1440;
    private int maxIndicatorsPerRun = 50;
    private int connectTimeoutMs = 3000;
    private int readTimeoutMs = 6000;
    private int maxRetries = 2;
    private long retryBackoffMs = 400L;
    private int maxResponseBytes = 131_072;
    private int circuitBreakerFailureThreshold = 5;
    private long circuitBreakerOpenSeconds = 60L;

    private ProviderConfig abuseipdb = new ProviderConfig(
            true,
            "",
            "https://api.abuseipdb.com",
            30,
            new BigDecimal("0.85")
    );
    private ProviderConfig alienvaultOtx = new ProviderConfig(
            true,
            "",
            "https://otx.alienvault.com",
            30,
            new BigDecimal("0.75")
    );
    private ProviderConfig urlhaus = new ProviderConfig(
            true,
            "",
            "https://urlhaus-api.abuse.ch",
            30,
            new BigDecimal("0.85")
    );
    private ProviderConfig virustotal = new ProviderConfig(
            true,
            "",
            "https://www.virustotal.com",
            4,
            new BigDecimal("0.90")
    );

    public static class ProviderConfig {
        private boolean enabled;
        private String apiKey;
        private String baseUrl;
        private int rateLimitPerMinute;
        private BigDecimal reliability;

        public ProviderConfig() {
            this(true, "", "", 10, new BigDecimal("0.70"));
        }

        public ProviderConfig(
                boolean enabled,
                String apiKey,
                String baseUrl,
                int rateLimitPerMinute,
                BigDecimal reliability
        ) {
            this.enabled = enabled;
            this.apiKey = apiKey;
            this.baseUrl = baseUrl;
            this.rateLimitPerMinute = rateLimitPerMinute;
            this.reliability = reliability;
        }

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getApiKey() { return apiKey; }
        public void setApiKey(String apiKey) { this.apiKey = apiKey; }
        public String getBaseUrl() { return baseUrl; }
        public void setBaseUrl(String baseUrl) { this.baseUrl = baseUrl; }
        public int getRateLimitPerMinute() { return rateLimitPerMinute; }
        public void setRateLimitPerMinute(int rateLimitPerMinute) { this.rateLimitPerMinute = rateLimitPerMinute; }
        public BigDecimal getReliability() { return reliability; }
        public void setReliability(BigDecimal reliability) { this.reliability = reliability; }
    }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isAutoEnrichOnIngestion() { return autoEnrichOnIngestion; }
    public void setAutoEnrichOnIngestion(boolean autoEnrichOnIngestion) { this.autoEnrichOnIngestion = autoEnrichOnIngestion; }
    public int getCacheTtlMinutes() { return cacheTtlMinutes; }
    public void setCacheTtlMinutes(int cacheTtlMinutes) { this.cacheTtlMinutes = cacheTtlMinutes; }
    public int getMaxIndicatorsPerRun() { return maxIndicatorsPerRun; }
    public void setMaxIndicatorsPerRun(int maxIndicatorsPerRun) { this.maxIndicatorsPerRun = maxIndicatorsPerRun; }
    public int getConnectTimeoutMs() { return connectTimeoutMs; }
    public void setConnectTimeoutMs(int connectTimeoutMs) { this.connectTimeoutMs = connectTimeoutMs; }
    public int getReadTimeoutMs() { return readTimeoutMs; }
    public void setReadTimeoutMs(int readTimeoutMs) { this.readTimeoutMs = readTimeoutMs; }
    public int getMaxRetries() { return maxRetries; }
    public void setMaxRetries(int maxRetries) { this.maxRetries = maxRetries; }
    public long getRetryBackoffMs() { return retryBackoffMs; }
    public void setRetryBackoffMs(long retryBackoffMs) { this.retryBackoffMs = retryBackoffMs; }
    public int getMaxResponseBytes() { return maxResponseBytes; }
    public void setMaxResponseBytes(int maxResponseBytes) { this.maxResponseBytes = maxResponseBytes; }
    public int getCircuitBreakerFailureThreshold() { return circuitBreakerFailureThreshold; }
    public void setCircuitBreakerFailureThreshold(int circuitBreakerFailureThreshold) { this.circuitBreakerFailureThreshold = circuitBreakerFailureThreshold; }
    public long getCircuitBreakerOpenSeconds() { return circuitBreakerOpenSeconds; }
    public void setCircuitBreakerOpenSeconds(long circuitBreakerOpenSeconds) { this.circuitBreakerOpenSeconds = circuitBreakerOpenSeconds; }
    public ProviderConfig getAbuseipdb() { return abuseipdb; }
    public void setAbuseipdb(ProviderConfig abuseipdb) { this.abuseipdb = abuseipdb; }
    public ProviderConfig getAlienvaultOtx() { return alienvaultOtx; }
    public void setAlienvaultOtx(ProviderConfig alienvaultOtx) { this.alienvaultOtx = alienvaultOtx; }
    public ProviderConfig getUrlhaus() { return urlhaus; }
    public void setUrlhaus(ProviderConfig urlhaus) { this.urlhaus = urlhaus; }
    public ProviderConfig getVirustotal() { return virustotal; }
    public void setVirustotal(ProviderConfig virustotal) { this.virustotal = virustotal; }
}
