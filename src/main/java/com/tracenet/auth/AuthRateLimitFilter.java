package com.tracenet.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.common.ApiResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Lightweight in-memory fixed-window rate limiter protecting public auth endpoints
 * against credential-stuffing and registration spam (no external broker/Redis).
 */
@Component
public class AuthRateLimitFilter extends OncePerRequestFilter {

    private static final Set<String> PROTECTED_PATHS = Set.of(
            "/api/v1/auth/login",
            "/api/v1/auth/register"
    );
    private static final int MAX_TRACKED_KEYS = 10_000;

    private record WindowCounter(long windowStartEpochSec, AtomicInteger count) {}

    private final boolean enabled;
    private final int maxRequests;
    private final long windowSeconds;
    private final ObjectMapper objectMapper;
    private final Map<String, WindowCounter> counters = new ConcurrentHashMap<>();

    public AuthRateLimitFilter(
            @Value("${tracenet.security.rate-limit.enabled:true}") boolean enabled,
            @Value("${tracenet.security.rate-limit.max-requests:30}") int maxRequests,
            @Value("${tracenet.security.rate-limit.window-seconds:60}") long windowSeconds,
            ObjectMapper objectMapper
    ) {
        this.enabled = enabled;
        this.maxRequests = Math.max(1, maxRequests);
        this.windowSeconds = Math.max(1L, windowSeconds);
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!enabled) {
            return true;
        }
        return !"POST".equalsIgnoreCase(request.getMethod())
                || !PROTECTED_PATHS.contains(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        long nowSec = Instant.now().getEpochSecond();
        pruneIfOversized(nowSec);

        String key = resolveClientKey(request) + ":" + request.getRequestURI();
        WindowCounter current = counters.compute(key, (k, existing) -> {
            if (existing == null || nowSec - existing.windowStartEpochSec() >= windowSeconds) {
                return new WindowCounter(nowSec, new AtomicInteger(1));
            }
            existing.count().incrementAndGet();
            return existing;
        });

        if (current.count().get() > maxRequests) {
            long retryAfter = Math.max(1L, windowSeconds - (nowSec - current.windowStartEpochSec()));
            response.setStatus(429);
            response.setHeader("Retry-After", String.valueOf(retryAfter));
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            ApiResponse<Void> body = ApiResponse.error(
                    "TOO_MANY_REQUESTS",
                    "Too many authentication attempts. Please retry later."
            );
            response.getWriter().write(objectMapper.writeValueAsString(body));
            return;
        }

        filterChain.doFilter(request, response);
    }

    private String resolveClientKey(HttpServletRequest request) {
        // Use remoteAddr by default to prevent spoofed X-Forwarded-For bypasses when proxy trust isn't configured
        String addr = request.getRemoteAddr();
        return addr != null ? addr : "unknown";
    }

    private void pruneIfOversized(long nowSec) {
        if (counters.size() < MAX_TRACKED_KEYS) {
            return;
        }
        counters.entrySet().removeIf(e -> nowSec - e.getValue().windowStartEpochSec() >= windowSeconds);
    }
}
