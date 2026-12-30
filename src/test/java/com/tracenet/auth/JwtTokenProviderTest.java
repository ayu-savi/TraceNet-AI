package com.tracenet.auth;

import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class JwtTokenProviderTest {

    private JwtTokenProvider tokenProvider;
    private final String secret = "404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970";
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
}
