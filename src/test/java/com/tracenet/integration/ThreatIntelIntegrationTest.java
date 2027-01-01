package com.tracenet.integration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.EventOutcome;
import com.tracenet.domain.event.EventRecordLocatorType;
import com.tracenet.domain.event.EventSeverity;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.EvidenceStatus;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ThreatIntelIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper objectMapper;
    @Autowired private EvidenceRepository evidenceRepository;
    @Autowired private ForensicEventRepository eventRepository;

    @Test
    void extractsEnrichesSafelyAndEnforcesCrossInvestigationIsolation() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String ownerToken = registerAndLogin("intel_owner_" + suffix, "intel_owner_" + suffix + "@tracenet.test");
        String outsiderToken = registerAndLogin("intel_other_" + suffix, "intel_other_" + suffix + "@tracenet.test");

        // Create investigation
        MvcResult createInv = mockMvc.perform(post("/api/v1/investigations")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "title", "Phase 11 Threat Intel Case",
                                "description", "Testing IOC extraction and safe unconfigured enrichment",
                                "priority", "HIGH"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();

        UUID invId = UUID.fromString(objectMapper.readTree(createInv.getResponse().getContentAsString())
                .path("data").path("id").asText());
        UUID ownerId = fetchUserId(ownerToken);

        Evidence ev = new Evidence();
        ev.setInvestigationId(invId);
        ev.setFileName("intel_sample.jsonl");
        ev.setFileType(EvidenceFileType.JSON);
        ev.setMimeType("application/x-ndjson");
        ev.setFileSizeBytes(120L);
        ev.setSha256Hash("b".repeat(64));
        ev.setStoragePath("b".repeat(64));
        ev.setStatus(EvidenceStatus.ANALYZED);
        ev.setUploadedById(ownerId);
        ev = evidenceRepository.save(ev);

        ForensicEvent evt = new ForensicEvent();
        evt.setInvestigationId(invId);
        evt.setEvidenceId(ev.getId());
        evt.setTimestampUtc(Instant.parse("2026-12-30T12:00:00Z"));
        evt.setRawRecordLocatorType(EventRecordLocatorType.LINE_NUMBER);
        evt.setRawRecordLocatorValue(1);
        evt.setRawRecordNumber(1);
        evt.setEventFingerprint("fp-p11-" + suffix);
        evt.setParserName("JSON");
        evt.setParserVersion("1.0");
        evt.setEventType("DNS_QUERY");
        evt.setCategory(EventCategory.DNS);
        evt.setSeverity(EventSeverity.HIGH);
        evt.setOutcome(EventOutcome.SUCCESS);
        evt.setSourceIp("10.10.1.25");
        evt.setDestinationIp("1.1.1.1");
        evt.setDomain("c2-signal.attacker.org");
        evt.setRawPayload("Outbound connection from 10.10.1.25 to 1.1.1.1 domain c2-signal.attacker.org");
        eventRepository.save(evt);

        // Provider status exposes zero API keys
        MvcResult providersRes = mockMvc.perform(get("/api/v1/intelligence/providers/status")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();
        String providerBody = providersRes.getResponse().getContentAsString();
        assertThat(providerBody).doesNotContain("apiKey");
        assertThat(providerBody).contains("ABUSEIPDB", "ALIENVAULT_OTX", "URLHAUS", "VIRUSTOTAL");

        // Trigger enrichment (all providers unconfigured -> honest NOT_CONFIGURED status, no fake scores)
        mockMvc.perform(post("/api/v1/investigations/" + invId + "/intelligence/enrich")
                        .header("Authorization", "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("NOT_CONFIGURED"))
                .andExpect(jsonPath("$.data.indicatorsSkippedNonPublic").value(1));

        // Verify list indicators + detail endpoint
        MvcResult listRes = mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/indicators")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode content = objectMapper.readTree(listRes.getResponse().getContentAsString())
                .path("data").path("content");
        assertThat(content.size()).isGreaterThanOrEqualTo(3);

        String publicIndicatorId = null;
        for (JsonNode node : content) {
            if ("1.1.1.1".equals(node.path("normalizedValue").asText())) {
                publicIndicatorId = node.path("id").asText();
                assertThat(node.path("publicRoutable").asBoolean()).isTrue();
                assertThat(node.path("originClassification").asText()).isEqualTo("OBSERVED");
            }
        }
        assertThat(publicIndicatorId).isNotNull();

        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/indicators/" + publicIndicatorId)
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.enrichmentStatus").value("NOT_CONFIGURED"))
                .andExpect(jsonPath("$.data.sampleLocations[0].evidenceFileName").value("intel_sample.jsonl"));

        // Verify summary endpoint
        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/summary")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.nonPublicSkippedIndicators").value(1))
                .andExpect(jsonPath("$.data.publicIndicators").value(2));

        // Cross-investigation outsider MUST receive 403
        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/summary")
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/v1/investigations/" + invId + "/intelligence/indicators")
                        .header("Authorization", "Bearer " + outsiderToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/investigations/" + invId + "/intelligence/enrich")
                        .header("Authorization", "Bearer " + outsiderToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    private String registerAndLogin(String username, String email) throws Exception {
        String password = "Phase11TestPassword!2026";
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
