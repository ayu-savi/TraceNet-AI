package com.tracenet.auth;

import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtTokenProviderTest {

    private JwtTokenProvider tokenProvider;
    private final String secret = Base64.getEncoder()
            .encodeToString("test-only-jwt-secret-key-for-tracenet-ai-256".getBytes(StandardCharsets.UTF_8));
    private final long expirationMs = 3600000;

    @BeforeEach
    void setUp() {
        tokenProvider = new JwtTokenProvider(secret, expirationMs);
    }

    @Test
    @DisplayName("Should generate and validate JWT token successfully")
    void shouldGenerateAndValidateToken() {
        User user = new User("forensic_analyst", "analyst@tracenet.ai", "hash", "Jane Doe", Role.ROLE_INVESTIGATOR);
        user.setId(UUID.randomUUID());

        UserPrincipal principal = UserPrincipal.create(user);
        String token = tokenProvider.generateToken(principal);

        assertThat(token).isNotBlank();
        assertThat(tokenProvider.validateToken(token)).isTrue();
        assertThat(tokenProvider.getUsernameFromJwt(token)).isEqualTo("forensic_analyst");
        assertThat(tokenProvider.getUserIdFromJwt(token)).isEqualTo(user.getId());
    }

    @Test
    @DisplayName("Should reject malformed JWT token")
    void shouldRejectInvalidToken() {
        assertThat(tokenProvider.validateToken("invalid.token.string")).isFalse();
    }

    @Test
    @DisplayName("Should reject blank JWT secret in non-local profiles")
    void shouldRejectBlankSecretOutsideLocalProfile() {
        MockEnvironment prodEnv = new MockEnvironment();
        prodEnv.setActiveProfiles("prod");
        assertThatThrownBy(() -> new JwtTokenProvider("", expirationMs, prodEnv))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TRACENET_JWT_SECRET");
    }

    @Test
    @DisplayName("Should generate ephemeral key when secret is blank in local profile")
    void shouldAllowEphemeralKeyInLocalProfile() {
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        JwtTokenProvider localProvider = new JwtTokenProvider("", expirationMs, localEnv);

        User user = new User("local_user", "local@tracenet.ai", "hash", "Local User", Role.ROLE_INVESTIGATOR);
        user.setId(UUID.randomUUID());
        String token = localProvider.generateToken(UserPrincipal.create(user));

        assertThat(localProvider.validateToken(token)).isTrue();
    }
}
