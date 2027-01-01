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
class WorkspaceIntelligenceIntegrationTest {

    private static final Path TEMP_CAS = createTempDir("tracenet-p9-cas-");
    private static final Path TEMP_REPORTS = createTempDir("tracenet-p9-reports-");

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
    @DisplayName("Serves real dashboard intelligence, case overview, and isolated global search")
    void servesIntelligenceOverviewAndIsolatedSearch() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String password = "StrongPhase9Password!2026";
        String ownerUser = "p9_owner_" + suffix;
        String outsiderUser = "p9_outsider_" + suffix;

        register(ownerUser, ownerUser + "@tracenet.test", password);
        register(outsiderUser, outsiderUser + "@tracenet.test", password);
        String ownerToken = login(ownerUser, password);
        String outsiderToken = login(outsiderUser, password);

        // Create investigation with unique searchable token
        String uniqueToken = "beacon_" + suffix;
        MvcResult createInvRes = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "Operation " + uniqueToken,
                                "description", "SSH compromise & pivot",
                                "priority", "HIGH"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String invId = readJson(createInvRes).path("data").path("id").asText();

        String authLog = String.join("\n",
                "Dec 30 11:00:01 edge-01 sshd[11]: Failed password for admin from 203.0.113.77 port 40001 ssh2",
                "Dec 30 11:00:02 edge-01 sshd[12]: Failed password for admin from 203.0.113.77 port 40002 ssh2",
                "Dec 30 11:00:03 edge-01 sshd[13]: Failed password for admin from 203.0.113.77 port 40003 ssh2",
                "Dec 30 11:00:05 edge-01 sshd[14]: Accepted password for admin from 203.0.113.77 port 40004 ssh2"
        ) + "\n";
        MockMultipartFile file = new MockMultipartFile(
                "file", uniqueToken + ".log", "text/plain", authLog.getBytes(StandardCharsets.UTF_8)
        );
        mockMvc.perform(multipart("/api/v1/investigations/" + invId + "/evidence")
                        .file(file)
                        .param("fileType", "AUTH_LOG")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isAccepted());

        for (int i = 0; i < 20; i++) {
            ingestionWorker.drainNextJob();
            MvcResult eventsRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/events")
                            .header("Authorization", "Bearer " + ownerToken))
                    .andExpect(status().isOk())
                    .andReturn();
            if (readJson(eventsRes).path("data").path("totalElements").asInt() >= 4) {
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
        mockMvc.perform(post("/api/v1/investigations/" + invId + "/reports/generate")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("reportType", "EXECUTIVE_SUMMARY"))))
                .andExpect(status().isCreated());

        // 1. Dashboard summary must return real non-zero counts (no hardcoded 0L)
        MvcResult summaryRes = mockMvc.perform(get("/api/v1/dashboard/summary")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode summary = readJson(summaryRes).path("data");
        assertThat(summary.path("totalEvidenceIngested").asLong()).isGreaterThanOrEqualTo(1L);
        assertThat(summary.path("totalEventsProcessed").asLong()).isGreaterThanOrEqualTo(4L);

        // 2. Dashboard intelligence returns populated scoped data for owner
        MvcResult intelRes = mockMvc.perform(get("/api/v1/dashboard/intelligence")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode intel = readJson(intelRes).path("data");
        assertThat(intel.path("totalInvestigations").asLong()).isEqualTo(1L);
        assertThat(intel.path("totalReports").asLong()).isEqualTo(1L);
        assertThat(intel.path("caseSummaries").size()).isEqualTo(1);
        assertThat(intel.path("caseSummaries").get(0).path("evidenceCount").asLong()).isEqualTo(1L);
        assertThat(intel.path("caseSummaries").get(0).path("eventCount").asLong()).isGreaterThanOrEqualTo(4L);
        assertThat(intel.path("recentActivity").size()).isGreaterThan(0);

        // Outsider sees zero cases / zero leaks in dashboard intelligence
        MvcResult outsiderIntelRes = mockMvc.perform(get("/api/v1/dashboard/intelligence")
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode outsiderIntel = readJson(outsiderIntelRes).path("data");
        assertThat(outsiderIntel.path("totalInvestigations").asLong()).isZero();
        assertThat(outsiderIntel.path("priorityAlerts").size()).isZero();
        assertThat(outsiderIntel.path("recentActivity").size()).isZero();

        // 3. Investigation overview returns real scoped details and blocks outsider with 403
        MvcResult overviewRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/overview")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode overview = readJson(overviewRes).path("data");
        assertThat(overview.path("evidenceCount").asLong()).isEqualTo(1L);
        assertThat(overview.path("eventsCount").asLong()).isGreaterThanOrEqualTo(4L);
        assertThat(overview.path("reportsCount").asLong()).isEqualTo(1L);
        assertThat(overview.path("recentReports").size()).isEqualTo(1);
        assertThat(overview.path("recentActivity").size()).isGreaterThan(0);

        mockMvc.perform(get("/api/v1/investigations/" + invId + "/overview")
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isForbidden());

        // 4. Global search finds real records for owner, nothing for outsider, validates query length
        MvcResult invSearch = mockMvc.perform(get("/api/v1/search")
                        .param("q", uniqueToken)
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode invSearchData = readJson(invSearch).path("data");
        assertThat(invSearchData.path("investigations").size()).isEqualTo(1);
        assertThat(invSearchData.path("evidence").size()).isEqualTo(1);

        MvcResult entSearch = mockMvc.perform(get("/api/v1/search")
                        .param("q", "203.0.113.77")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(entSearch).path("data").path("entities").size()).isGreaterThan(0);

        MvcResult alertSearch = mockMvc.perform(get("/api/v1/search")
                        .param("q", "R-AUTH-001")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(alertSearch).path("data").path("alerts").size()).isGreaterThan(0);

        // Outsider search returns zero results across every category
        MvcResult outsiderSearch = mockMvc.perform(get("/api/v1/search")
                        .param("q", uniqueToken)
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(outsiderSearch).path("data").path("totalResults").asInt()).isZero();

        // Short query returns empty without error; oversized query returns 400
        MvcResult shortSearch = mockMvc.perform(get("/api/v1/search")
                        .param("q", "a")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(readJson(shortSearch).path("data").path("totalResults").asInt()).isZero();

        mockMvc.perform(get("/api/v1/search")
                        .param("q", "x".repeat(121))
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isBadRequest());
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
