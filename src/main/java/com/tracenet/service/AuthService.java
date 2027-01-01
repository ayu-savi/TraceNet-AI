package com.tracenet.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.api.auth.dto.AuthResponse;
import com.tracenet.api.auth.dto.LoginRequest;
import com.tracenet.api.auth.dto.RegisterRequest;
import com.tracenet.api.auth.dto.UserDto;
import com.tracenet.auth.JwtTokenProvider;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.audit.AuditLog;
import com.tracenet.domain.audit.AuditLogRepository;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Map;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider tokenProvider;
    private final AuditLogRepository auditLogRepository;
    private final ObjectMapper objectMapper;

    public AuthService(
            AuthenticationManager authenticationManager,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtTokenProvider tokenProvider,
            AuditLogRepository auditLogRepository,
            ObjectMapper objectMapper
    ) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenProvider = tokenProvider;
        this.auditLogRepository = auditLogRepository;
        this.objectMapper = objectMapper;
    }

    @Transactional
    public AuthResponse login(LoginRequest request, String ipAddress, String userAgent) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);
        UserPrincipal principal = (UserPrincipal) authentication.getPrincipal();
        String jwt = tokenProvider.generateToken(principal);

        User user = userRepository.findByUsername(principal.getUsername())
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + principal.getUsername()));

        auditLogRepository.save(new AuditLog(
                user.getId(),
                null,
                "USER_LOGIN_SUCCESS",
                "USER",
                user.getId().toString(),
                ipAddress,
                userAgent,
                serializeDetails(Map.of("username", user.getUsername()))
        ));

        return new AuthResponse(jwt, tokenProvider.getExpirationMs(), UserDto.fromEntity(user));
    }

    @Transactional
    public AuthResponse register(RegisterRequest request, String ipAddress, String userAgent) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username is already taken");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email is already registered");
        }

        Role role = Role.ROLE_INVESTIGATOR;

        User user = new User(
                request.getUsername(),
                request.getEmail(),
                passwordEncoder.encode(request.getPassword()),
                request.getFullName(),
                role
        );
        user = userRepository.save(user);

        UserPrincipal principal = UserPrincipal.create(user);
        String jwt = tokenProvider.generateToken(principal);

        auditLogRepository.save(new AuditLog(
                user.getId(),
                null,
                "USER_REGISTER_SUCCESS",
                "USER",
                user.getId().toString(),
                ipAddress,
                userAgent,
                serializeDetails(Map.of("username", user.getUsername(), "role", user.getRole().name()))
        ));

        return new AuthResponse(jwt, tokenProvider.getExpirationMs(), UserDto.fromEntity(user));
    }

    @Transactional
    public void logout(UserPrincipal principal, String ipAddress, String userAgent) {
        if (principal == null) {
            return;
        }
        auditLogRepository.save(new AuditLog(
                principal.getId(),
                null,
                "USER_LOGOUT",
                "USER",
                principal.getId().toString(),
                ipAddress,
                userAgent,
                serializeDetails(Map.of("username", principal.getUsername()))
        ));
    }

    @Transactional(readOnly = true)
    public UserDto getCurrentUser(UserPrincipal principal) {
        if (principal == null) {
            throw new org.springframework.security.authentication.BadCredentialsException("Authentication required");
        }
        User user = userRepository.findById(principal.getId())
                .orElseThrow(() -> new IllegalArgumentException("User not found with id: " + principal.getId()));
        return UserDto.fromEntity(user);
    }

    private String serializeDetails(Map<String, Object> details) {
        try {
            return objectMapper.writeValueAsString(details);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize audit log details", ex);
        }
    }
}
