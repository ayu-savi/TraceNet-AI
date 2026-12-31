package com.tracenet.auth;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.util.Date;
import java.util.UUID;

@Component
public class JwtTokenProvider {

    private static final Logger log = LoggerFactory.getLogger(JwtTokenProvider.class);
    private static final int MIN_SECRET_BYTES = 32;

    private final SecretKey key;
    private final long jwtExpirationMs;

    public JwtTokenProvider(String jwtSecret, long jwtExpirationMs) {
        this.key = buildSigningKey(jwtSecret, false);
        this.jwtExpirationMs = jwtExpirationMs;
    }

    @Autowired
    public JwtTokenProvider(
        @Value("${tracenet.security.jwt.secret:}") String jwtSecret,
        @Value("${tracenet.security.jwt.expiration-ms:86400000}") long jwtExpirationMs,
        Environment environment
    ) {
        boolean isLocalProfile = environment != null && environment.acceptsProfiles(Profiles.of("local"));
        this.key = buildSigningKey(jwtSecret, isLocalProfile);
        this.jwtExpirationMs = jwtExpirationMs;
    }

    private SecretKey buildSigningKey(String jwtSecret, boolean allowEphemeralForLocal) {
        if (!StringUtils.hasText(jwtSecret)) {
            if (allowEphemeralForLocal) {
                byte[] randomBytes = new byte[MIN_SECRET_BYTES];
                new SecureRandom().nextBytes(randomBytes);
                log.warn("TRACENET_JWT_SECRET is not set; generated ephemeral HMAC-SHA256 key for local profile. Tokens will invalidate on restart.");
                return Keys.hmacShaKeyFor(randomBytes);
            }
            throw new IllegalStateException(
                "tracenet.security.jwt.secret (TRACENET_JWT_SECRET) must be set to a Base64-encoded key of at least 256 bits."
            );
        }
        byte[] keyBytes = Decoders.BASE64.decode(jwtSecret.trim());
        if (keyBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException(
                "tracenet.security.jwt.secret must decode to at least " + MIN_SECRET_BYTES + " bytes (256 bits)."
            );
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public String generateToken(UserPrincipal userPrincipal) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationMs);

        String role = userPrincipal.getAuthorities().stream()
            .findFirst()
            .map(Object::toString)
            .orElse("ROLE_INVESTIGATOR");

        return Jwts.builder()
            .subject(userPrincipal.getUsername())
            .claim("userId", userPrincipal.getId().toString())
            .claim("email", userPrincipal.getEmail())
            .claim("fullName", userPrincipal.getFullName())
            .claim("role", role)
            .issuedAt(now)
            .expiration(expiryDate)
            .signWith(key)
            .compact();
    }

    public String getUsernameFromJwt(String token) {
        Claims claims = Jwts.parser()
            .verifyWith(key)
            .build()
            .parseSignedClaims(token)
            .getPayload();
        return claims.getSubject();
    }

    public UUID getUserIdFromJwt(String token) {
        Claims claims = Jwts.parser()
            .verifyWith(key)
            .build()
            .parseSignedClaims(token)
            .getPayload();
        return UUID.fromString(claims.get("userId", String.class));
    }

    public boolean validateToken(String authToken) {
        try {
            Jwts.parser().verifyWith(key).build().parseSignedClaims(authToken);
            return true;
        } catch (JwtException | IllegalArgumentException ex) {
            log.warn("Invalid JWT token: {}", ex.getMessage());
        }
        return false;
    }

    public long getExpirationMs() {
        return jwtExpirationMs;
    }
}
