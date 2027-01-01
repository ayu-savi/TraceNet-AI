package com.tracenet.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.ai.AiHypothesis;
import com.tracenet.domain.ai.AiHypothesisRepository;
import com.tracenet.domain.ai.EpistemicClassification;
import com.tracenet.domain.ai.HypothesisStatus;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import com.tracenet.domain.threatintel.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class EnterpriseHardeningIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private EvidenceRepository evidenceRepository;
    @Autowired private ThreatIndicatorRepository indicatorRepository;
    @Autowired private ThreatIntelEnrichmentRepository enrichmentRepository;
    @Autowired private AiHypothesisRepository hypothesisRepository;

    @Test
    void readinessLifecycleSqlPaginationAndHardenedReportWorkEndToEnd() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String token = registerAndLogin("p13_user_" + suffix, "p13_user_" + suffix + "@tracenet.test");
        UUID userId = fetchUserId(token);

        // 1. Operational readiness requires authentication and leaks zero secrets
        mockMvc.perform(get("/api/v1/system/readiness"))
                .andExpect(status().isUnauthorized());

        MvcResult readyRes = mockMvc.perform(get("/api/v1/system/readiness")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.databaseStatus").value("UP"))
                .andExpect(jsonPath("$.data.evidenceJobQueue.pending").isNumber())
                .andExpect(jsonPath("$.data.aiAssistant.configured").isBoolean())
                .andReturn();
        assertThat(readyRes.getResponse().getContentAsString()).doesNotContain("apiKey", "jwt.secret");

        // 2. Investigation lifecycle guard: ARCHIVED rejects edits until reopened to OPEN
        MvcResult createRes = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "Phase 13 Hardening Case",
                                "priority", "HIGH"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        UUID invId = UUID.fromString(objectMapper.readTree(createRes.getResponse().getContentAsString())
                .path("data").path("id").asText());

        mockMvc.perform(put("/api/v1/investigations/" + invId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("status", "ARCHIVED"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("ARCHIVED"));

        mockMvc.perform(put("/api/v1/investigations/" + invId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("title", "Illegal Edit While Archived"))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/investigations/" + invId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("status", "ACTIVE"))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/investigations/" + invId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("status", "OPEN"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("OPEN"));

        // 3. Threat Intel SQL-level provider & freshness pagination returns exact totalElements
        ThreatIndicator i1 = indicatorRepository.save(new ThreatIndicator(invId, IndicatorType.IP_ADDRESS, "1.1.1.1", "1.1.1.1", true, IpScope.PUBLIC));
        i1.setOccurrenceCount(50);
        i1.setAggregateVerdict(IntelVerdict.CONFLICTING);
        i1.setHasProviderConflict(true);
        indicatorRepository.save(i1);

        ThreatIndicator i2 = indicatorRepository.save(new ThreatIndicator(invId, IndicatorType.IP_ADDRESS, "8.8.8.8", "8.8.8.8", true, IpScope.PUBLIC));
        i2.setOccurrenceCount(1);
        indicatorRepository.save(i2);

        ThreatIntelEnrichment e2 = new ThreatIntelEnrichment();
        e2.setInvestigationId(invId);
        e2.setIndicatorId(i2.getId());
        e2.setProviderName("VIRUSTOTAL");
        e2.setOriginClassification(IntelligenceOrigin.EXTERNAL_INTELLIGENCE);
        e2.setResponseStatus(ProviderResponseStatus.SUCCESS);
        e2.setVerdict(IntelVerdict.BENIGN);
        e2.setSourceReliability(new BigDecimal("0.90"));
        e2.setRetrievedAt(Instant.now().minusSeconds(7200));
        e2.setExpiresAt(Instant.now().minusSeconds(60)); // STALE
        enrichmentRepository.save(e2);

        // Even with size=1 (where i1 has higher occurrenceCount), SQL provider filter MUST find i2 on page 0!
        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/indicators")
                        .param("provider", "VIRUSTOTAL")
                        .param("freshness", "STALE")
                        .param("page", "0")
                        .param("size", "1")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalElements").value(1))
                .andExpect(jsonPath("$.data.content[0].normalizedValue").value("8.8.8.8"));

        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/indicators")
                        .param("freshness", "UNENRICHED")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.totalElements").value(1))
                .andExpect(jsonPath("$.data.content[0].normalizedValue").value("1.1.1.1"));

        // 4. Hardened PDF report generation with evidence, external intel, conflicts, and hypothesis
        Evidence ev = new Evidence();
        ev.setInvestigationId(invId);
        ev.setFileName("failed_parse.log");
        ev.setFileType(EvidenceFileType.AUTH_LOG);
        ev.setMimeType("text/plain");
        ev.setFileSizeBytes(10L);
        ev.setSha256Hash("d".repeat(64));
        ev.setStoragePath("d".repeat(64));
        ev.setStatus(EvidenceStatus.FAILED);
        ev.setUploadedById(userId);
        evidenceRepository.save(ev);

        AiHypothesis hyp = new AiHypothesis();
        hyp.setInvestigationId(invId);
        hyp.setTitle("Test Hypothesis");
        hyp.setStatement("Statement");
        hyp.setRationale("Rationale");
        hyp.setEpistemicClassification(EpistemicClassification.UNVERIFIED_HYPOTHESIS);
        hyp.setStatus(HypothesisStatus.UNVERIFIED);
        hypothesisRepository.save(hyp);

        MvcResult reportRes = mockMvc.perform(post("/api/v1/investigations/" + invId + "/reports/generate")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("reportType", "FULL_FORENSIC"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.data.sha256Hash").isNotEmpty())
                .andReturn();
        String reportId = objectMapper.readTree(reportRes.getResponse().getContentAsString())
                .path("data").path("id").asText();

        mockMvc.perform(get("/api/v1/investigations/" + invId + "/reports/" + reportId + "/download")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    private String registerAndLogin(String username, String email) throws Exception {
        String password = "Phase13TestPassword!2026";
        MvcResult reg = mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", username,
                                "email", email,
                                "fullName", username,
                                "password", password
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(reg.getResponse().getContentAsString())
                .path("data").path("token").asText();
    }

    private UUID fetchUserId(String token) throws Exception {
        MvcResult me = mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        return UUID.fromString(objectMapper.readTree(me.getResponse().getContentAsString())
                .path("data").path("id").asText());
    }
}
