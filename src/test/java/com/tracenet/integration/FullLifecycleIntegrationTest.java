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
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Full end-to-end investigative lifecycle integration test spanning Phases 1 through 7
 * (auth, case creation, evidence upload & parsing, correlation, graph + edge evidence,
 * timeline, threat assessment + alert triage + evidence, AI copilot, PDF report SHA-256,
 * and cross-investigation isolation).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class FullLifecycleIntegrationTest {

    private static final Path TEMP_CAS = createTempDir("tracenet-e2e-cas-");
    private static final Path TEMP_REPORTS = createTempDir("tracenet-e2e-reports-");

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
    @DisplayName("Executes complete investigative lifecycle end-to-end with strict case isolation")
    void fullInvestigativeLifecycleEndToEnd() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String password = "StrongE2ePassword!2026";

        // 1. Register & login lead investigator + unrelated outsider
        String leadUser = "e2e_lead_" + suffix;
        String outsiderUser = "e2e_outsider_" + suffix;
        register(leadUser, leadUser + "@tracenet.test", password);
        register(outsiderUser, outsiderUser + "@tracenet.test", password);

        String leadToken = login(leadUser, password);
        String outsiderToken = login(outsiderUser, password);

        // 2. Create investigation
        MvcResult createInvRes = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + leadToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "E2E Bastion Breach",
                                "description", "Automated lifecycle verification",
                                "priority", "HIGH"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String investigationId = readJson(createInvRes).path("data").path("id").asText();
        assertThat(investigationId).isNotBlank();

        // 3. Upload realistic Linux auth evidence
        String authLog = String.join("\n",
                "Dec 30 10:00:01 bastion-01 sshd[101]: Failed password for ops_admin from 203.0.113.45 port 50101 ssh2",
                "Dec 30 10:00:02 bastion-01 sshd[102]: Failed password for ops_admin from 203.0.113.45 port 50102 ssh2",
                "Dec 30 10:00:03 bastion-01 sshd[103]: Failed password for ops_admin from 203.0.113.45 port 50103 ssh2",
                "Dec 30 10:00:05 bastion-01 sshd[104]: Accepted password for ops_admin from 203.0.113.45 port 50104 ssh2",
                "Dec 30 10:00:15 db-internal-01 sshd[201]: Accepted publickey for ops_admin from 10.10.1.10 port 49100 ssh2"
        ) + "\n";
        MockMultipartFile file = new MockMultipartFile(
                "file", "auth_e2e.log", "text/plain", authLog.getBytes(StandardCharsets.UTF_8)
        );

        MvcResult uploadRes = mockMvc.perform(multipart("/api/v1/investigations/" + investigationId + "/evidence")
                        .file(file)
                        .param("fileType", "AUTH_LOG")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isAccepted())
                .andReturn();
        assertThat(readJson(uploadRes).path("data").path("sha256Hash").asText()).hasSize(64);

        // Drain ingestion job synchronously and verify parsed events exist
        int eventsCount = 0;
        for (int attempt = 0; attempt < 20; attempt++) {
            ingestionWorker.drainNextJob();
            MvcResult eventsRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/events")
                            .header("Authorization", "Bearer " + leadToken))
                    .andExpect(status().isOk())
                    .andReturn();
            eventsCount = readJson(eventsRes).path("data").path("totalElements").asInt();
            if (eventsCount >= 5) {
                break;
            }
            Thread.sleep(50);
        }
        assertThat(eventsCount).isGreaterThanOrEqualTo(5);

        // 4. Run entity extraction & deterministic correlation pass
        MvcResult analysisRes = mockMvc.perform(post("/api/v1/investigations/" + investigationId + "/analysis/run")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(analysisRes).path("data").path("entitiesUpserted").asInt()).isGreaterThan(0);

        mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/observation-groups")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk());

        // 5. Graph + edge evidence endpoint
        MvcResult graphRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/graph")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode graphData = readJson(graphRes).path("data");
        assertThat(graphData.path("nodes").size()).isGreaterThan(0);
        if (graphData.path("edges").size() > 0) {
            String edgeId = graphData.path("edges").get(0).path("id").asText();
            mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/graph/edges/" + edgeId + "/evidence")
                            .header("Authorization", "Bearer " + leadToken))
                    .andExpect(status().isOk());
        }

        // 6. Timeline endpoint
        MvcResult timelineRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/timeline")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(timelineRes).path("data").path("totalEvents").asInt()).isGreaterThanOrEqualTo(5);

        // 7. Threat assessment, MITRE, alert evidence & triage
        MvcResult assessRes = mockMvc.perform(post("/api/v1/investigations/" + investigationId + "/threats/assess")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        int assessedRisk = readJson(assessRes).path("data").path("riskScore").asInt();

        MvcResult summaryRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/threats/summary")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(summaryRes).path("data").path("riskScore").asInt()).isEqualTo(assessedRisk);

        mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/threats/mitre")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk());

        MvcResult alertsRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/alerts")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode alertItems = readJson(alertsRes).path("data").path("items");
        if (alertItems.size() > 0) {
            String alertId = alertItems.get(0).path("id").asText();
            mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/alerts/" + alertId + "/evidence")
                            .header("Authorization", "Bearer " + leadToken))
                    .andExpect(status().isOk());
            mockMvc.perform(patch("/api/v1/investigations/" + investigationId + "/alerts/" + alertId + "/triage")
                            .header("Authorization", "Bearer " + leadToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "status", "ACKNOWLEDGED",
                                    "triageNotes", "E2E verified"
                            ))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.status").value("ACKNOWLEDGED"));
        }

        // 8. Grounded AI Copilot conversation & message (offline deterministic responder)
        MvcResult convRes = mockMvc.perform(post("/api/v1/investigations/" + investigationId + "/assistant/conversations")
                        .header("Authorization", "Bearer " + leadToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("title", "E2E Inquiry"))))
                .andExpect(status().isCreated())
                .andReturn();
        String convId = readJson(convRes).path("data").path("id").asText();

        MvcResult msgRes = mockMvc.perform(post("/api/v1/investigations/" + investigationId + "/assistant/conversations/" + convId + "/messages")
                        .header("Authorization", "Bearer " + leadToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("content", "Summarize key findings"))))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(msgRes).path("data").path("unverifiedCitationsStripped").asInt()).isZero();

        // 9. Forensic PDF generation & SHA-256 verified download
        MvcResult reportRes = mockMvc.perform(post("/api/v1/investigations/" + investigationId + "/reports/generate")
                        .header("Authorization", "Bearer " + leadToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "reportType", "FULL_FORENSIC",
                                "title", "E2E Full Forensic Report"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String reportId = readJson(reportRes).path("data").path("id").asText();
        String expectedSha = readJson(reportRes).path("data").path("sha256Hash").asText();

        MvcResult dlRes = mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/reports/" + reportId + "/download")
                        .header("Authorization", "Bearer " + leadToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-SHA256", expectedSha))
                .andReturn();
        byte[] pdfBytes = dlRes.getResponse().getContentAsByteArray();
        assertThat(new String(pdfBytes, 0, 4, StandardCharsets.US_ASCII)).isEqualTo("%PDF");
        String actualSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(pdfBytes));
        assertThat(actualSha).isEqualTo(expectedSha);

        // 10. Outsider must be blocked from accessing the investigation (403)
        mockMvc.perform(get("/api/v1/investigations/" + investigationId)
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/" + investigationId + "/reports/" + reportId + "/download")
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
