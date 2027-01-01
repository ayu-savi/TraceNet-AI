package com.tracenet.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import com.tracenet.service.storage.CasStorageService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class CrossInvestigationSecurityIntegrationTest {

    private static final Path TEMP_CAS_ROOT = createTempDir("tracenet-phase1-cas-");
    private static final Path TEMP_REPORTS_ROOT = createTempDir("tracenet-phase1-reports-");

    @DynamicPropertySource
    static void overrideStoragePaths(DynamicPropertyRegistry registry) {
        registry.add("tracenet.storage.cas-root", () -> TEMP_CAS_ROOT.toString());
        registry.add("tracenet.storage.reports-root", () -> TEMP_REPORTS_ROOT.toString());
    }

    private static Path createTempDir(String prefix) {
        try {
            Path dir = Files.createTempDirectory(prefix);
            dir.toFile().deleteOnExit();
            return dir;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to create temp dir", ex);
        }
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private CasStorageService casStorageService;

    @Test
    @DisplayName("Enforces cross-investigation isolation, role guards, audit RBAC, security headers, and evidence integrity")
    void enforcesIsolationHeadersAuditAndEvidenceIntegrity() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String password = "StrongSecurityPassword!1";

        User alice = createUser("alice_" + suffix, Role.ROLE_INVESTIGATOR, password);
        User bob = createUser("bob_" + suffix, Role.ROLE_INVESTIGATOR, password);
        User auditor = createUser("auditor_" + suffix, Role.ROLE_AUDITOR, password);
        User admin = createUser("admin_" + suffix, Role.ROLE_ADMIN, password);

        String aliceToken = login(alice.getUsername(), password);
        String bobToken = login(bob.getUsername(), password);
        String auditorToken = login(auditor.getUsername(), password);
        String adminToken = login(admin.getUsername(), password);

        // 1. Alice creates Case A and uploads evidence
        MvcResult createInvResult = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "Alice Private Case " + suffix,
                                "description", "Confidential case",
                                "priority", "HIGH"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().exists("Referrer-Policy"))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"))
                .andReturn();
        String caseAId = objectMapper.readTree(createInvResult.getResponse().getContentAsString())
                .path("data").path("id").asText();

        MockMultipartFile file = new MockMultipartFile(
                "file",
                "auth_integrity.log",
                "text/plain",
                ("2026-12-31T10:00:00Z bastion sshd[101]: Failed password for admin from 203.0.113.9 port 22 ssh2\n")
                        .getBytes(StandardCharsets.UTF_8)
        );
        MvcResult uploadResult = mockMvc.perform(multipart("/api/v1/investigations/{id}/evidence", caseAId)
                        .file(file)
                        .param("fileType", "AUTH_LOG")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isAccepted())
                .andReturn();
        JsonNode uploadData = objectMapper.readTree(uploadResult.getResponse().getContentAsString()).path("data");
        String evidenceId = uploadData.path("id").asText();
        String expectedSha256 = uploadData.path("sha256Hash").asText();

        // 2. Bob (non-member) is denied across all Case A resources and system audit logs
        mockMvc.perform(get("/api/v1/investigations/{id}", caseAId).header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("FORBIDDEN"));
        mockMvc.perform(put("/api/v1/investigations/{id}", caseAId)
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("title", "Hijack"))))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/{id}/evidence", caseAId).header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/investigations/{id}/evidence/{evId}/verify", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/{id}/evidence/{evId}/download", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/{id}/evidence/{evId}/provenance", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/{id}/audit-logs", caseAId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/investigations/{id}/members", caseAId)
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("userId", bob.getId().toString(), "roleInCase", "LEAD"))))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/audit-logs").header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden());

        // 3. Alice adds Bob as ANALYST -> Bob can read/verify/audit but cannot manage case
        mockMvc.perform(post("/api/v1/investigations/{id}/members", caseAId)
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "userId", bob.getId().toString(),
                                "roleInCase", "ANALYST"
                        ))))
                .andExpect(status().isCreated());

        mockMvc.perform(get("/api/v1/investigations/{id}", caseAId).header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk());
        mockMvc.perform(put("/api/v1/investigations/{id}", caseAId)
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("title", "Still Denied"))))
                .andExpect(status().isForbidden());

        // 4. Verify integrity (intact), download with SHA-256 header, and inspect provenance
        mockMvc.perform(post("/api/v1/investigations/{id}/evidence/{evId}/verify", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("VERIFIED"))
                .andExpect(jsonPath("$.data.verified").value(true))
                .andExpect(jsonPath("$.data.expectedSha256").value(expectedSha256))
                .andExpect(jsonPath("$.data.actualSha256").value(expectedSha256));

        mockMvc.perform(get("/api/v1/investigations/{id}/evidence/{evId}/download", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-SHA256", expectedSha256))
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"auth_integrity.log\""));

        mockMvc.perform(get("/api/v1/investigations/{id}/evidence/{evId}/provenance", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.uploadedByUsername").value(alice.getUsername()))
                .andExpect(jsonPath("$.data.recentAuditEntries").isNotEmpty());

        // 5. Simulate on-disk tampering -> verify detects MISMATCH and audits failure
        Path casBlob = casStorageService.resolveCasPath(expectedSha256);
        makeWritable(casBlob);
        Files.writeString(casBlob, "TAMPERED_PAYLOAD_DATA", StandardCharsets.UTF_8);

        mockMvc.perform(post("/api/v1/investigations/{id}/evidence/{evId}/verify", caseAId, evidenceId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("MISMATCH"))
                .andExpect(jsonPath("$.data.verified").value(false));

        // 6. Auditor & Admin can query system audit logs; Case audit logs contain verification failure
        mockMvc.perform(get("/api/v1/audit-logs").header("Authorization", "Bearer " + auditorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.items").isNotEmpty());
        mockMvc.perform(get("/api/v1/audit-logs").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/investigations/{id}/audit-logs", caseAId)
                        .param("action", "EVIDENCE_INTEGRITY_FAILED")
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalElements").value(1));

        // 7. User directory excludes passwordHash and email
        MvcResult usersResult = mockMvc.perform(get("/api/v1/users")
                        .param("search", alice.getUsername())
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andReturn();
        String usersBody = usersResult.getResponse().getContentAsString();
        assertThat(usersBody).contains(alice.getUsername());
        assertThat(usersBody).doesNotContain("passwordHash");
        assertThat(usersBody).doesNotContain(alice.getEmail());

        // 8. Logout records audit event; deactivated user's JWT is rejected
        mockMvc.perform(post("/api/v1/auth/logout").header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/audit-logs")
                        .param("action", "USER_LOGOUT")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalElements").value(1));

        bob.setActive(false);
        userRepository.save(bob);
        mockMvc.perform(get("/api/v1/auth/me").header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isUnauthorized());
    }

    private User createUser(String username, Role role, String rawPassword) {
        return userRepository.save(new User(
                username,
                username + "@tracenet.local",
                passwordEncoder.encode(rawPassword),
                "User " + username,
                role
        ));
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .path("data").path("token").asText();
    }

    private void makeWritable(Path path) throws Exception {
        DosFileAttributeView dosView = Files.getFileAttributeView(path, DosFileAttributeView.class);
        if (dosView != null) {
            dosView.setReadOnly(false);
            return;
        }
        try {
            Files.setPosixFilePermissions(path, EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException ignored) {
            path.toFile().setWritable(true);
        }
    }
}
