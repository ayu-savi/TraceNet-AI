package com.tracenet.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class AuthRateLimitFilterTest {

    @Test
    @DisplayName("Should allow requests within quota and return 429 with Retry-After when exceeded")
    void shouldThrottleExcessAuthRequests() throws Exception {
        AuthRateLimitFilter filter = new AuthRateLimitFilter(true, 2, 60, new ObjectMapper().findAndRegisterModules());
        FilterChain chain = mock(FilterChain.class);

        for (int i = 0; i < 2; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/auth/login");
            req.setRemoteAddr("198.51.100.10");
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, chain);
            assertThat(res.getStatus()).isEqualTo(200);
        }

        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/api/v1/auth/login");
        blockedReq.setRemoteAddr("198.51.100.10");
        MockHttpServletResponse blockedRes = new MockHttpServletResponse();
        filter.doFilter(blockedReq, blockedRes, chain);

        assertThat(blockedRes.getStatus()).isEqualTo(429);
        assertThat(blockedRes.getHeader("Retry-After")).isNotBlank();
        assertThat(blockedRes.getContentAsString()).contains("TOO_MANY_REQUESTS");
        verify(chain, times(2)).doFilter(any(), any());
    }

    @Test
    @DisplayName("Should bypass non-auth endpoints and GET requests")
    void shouldSkipNonAuthEndpoints() throws Exception {
        AuthRateLimitFilter filter = new AuthRateLimitFilter(true, 1, 60, new ObjectMapper());
        FilterChain chain = mock(FilterChain.class);

        for (int i = 0; i < 3; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/health");
            req.setRemoteAddr("198.51.100.20");
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, chain);
            assertThat(res.getStatus()).isEqualTo(200);
        }
        verify(chain, times(3)).doFilter(any(), any());
    }
}
