package com.tracenet.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.service.evidence.EvidenceIngestionWorker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AttackReconstructionIntegrationTest {

    private static final Path TEMP_CAS = createTempDir("tracenet-p10-cas-");
    private static final Path TEMP_REPORTS = createTempDir("tracenet-p10-reports-");

    @DynamicPropertySource
    static void overridePaths(DynamicPropertyRegistry registry) {
        registry.add("tracenet.storage.cas-root", () -> TEMP_CAS.toString());
        registry.add("tracenet.storage.reports-root", () -> TEMP_REPORTS.toString());
        registry.add("tracenet.security.rate-limit.max-requests", () -> "200");
        registry.add("tracenet.ai.gemini.api-key", () -> "");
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

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private EvidenceIngestionWorker ingestionWorker;

    @Test
    @DisplayName("Serves evidence-backed reconstruction with MITRE filtering and enforces 403 isolation")
    void servesReconstructionAndEnforcesIsolation() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String password = "StrongPhase10Password!2026";
        String ownerUser = "p10_owner_" + suffix;
        String outsiderUser = "p10_outsider_" + suffix;

        register(ownerUser, ownerUser + "@tracenet.test", password);
        register(outsiderUser, outsiderUser + "@tracenet.test", password);
        String ownerToken = login(ownerUser, password);
        String outsiderToken = login(outsiderUser, password);

        MvcResult createInvRes = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "Reconstruction Case " + suffix,
                                "description", "End-to-end attack path verification",
                                "priority", "CRITICAL"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String invId = readJson(createInvRes).path("data").path("id").asText();

        String authLog = String.join("\n",
                "Dec 30 12:00:01 bastion-01 sshd[10]: Failed password for ops_admin from 203.0.113.88 port 50001 ssh2",
                "Dec 30 12:00:02 bastion-01 sshd[11]: Failed password for ops_admin from 203.0.113.88 port 50002 ssh2",
                "Dec 30 12:00:03 bastion-01 sshd[12]: Failed password for ops_admin from 203.0.113.88 port 50003 ssh2",
                "Dec 30 12:00:05 bastion-01 sshd[13]: Accepted password for ops_admin from 203.0.113.88 port 50004 ssh2",
                "Dec 30 12:00:12 db-01 sshd[20]: Accepted publickey for ops_admin from 10.10.1.10 port 49001 ssh2"
        ) + "\n";
        mockMvc.perform(multipart("/api/v1/investigations/" + invId + "/evidence")
                        .file(new MockMultipartFile("file", "auth_p10.log", "text/plain", authLog.getBytes(StandardCharsets.UTF_8)))
                        .param("fileType", "AUTH_LOG")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isAccepted());

        for (int i = 0; i < 20; i++) {
            ingestionWorker.drainNextJob();
            MvcResult eventsRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/events")
                            .header("Authorization", "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andReturn();
            if (readJson(eventsRes).path("data").path("totalElements").asInt() >= 5) {
                break;
            }
            Thread.sleep(50);
        }

        mockMvc.perform(post("/api/v1/investigations/" + invId + "/analysis/run")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/investigations/" + invId + "/threats/assess")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk());

        // Full reconstruction
        MvcResult reconRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/reconstruction")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode data = readJson(reconRes).path("data");
        assertThat(data.path("nodes").size()).isGreaterThan(0);
        assertThat(data.path("events").size()).isEqualTo(5);
        assertThat(data.path("evidenceSources").size()).isEqualTo(1);
        assertThat(data.path("evidenceSources").get(0).path("sha256Hash").asText()).hasSize(64);
        assertThat(data.path("mitreCoverage").size()).isGreaterThan(0);

        // MITRE-filtered reconstruction
        MvcResult mitreRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/reconstruction")
                        .param("mitreTechniqueId", "T1110")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(mitreRes).path("data").path("activeMitreFilter").asText()).isEqualTo("T1110");

        // Outsider blocked with 403
        mockMvc.perform(get("/api/v1/investigations/" + invId + "/reconstruction")
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isForbidden());
    }

    private void register(String username, String email, String password) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "email", email,
                                "fullName", "Test " + username,
                                "password", password
                        ))))
                .andExpect(status().isOk());
    }

    private String login(String username, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return readJson(res).path("data").path("token").asText();
    }

    private JsonNode readJson(MvcResult res) throws Exception {
        return objectMapper.readTree(res.getResponse().getContentAsString());
    }
}
