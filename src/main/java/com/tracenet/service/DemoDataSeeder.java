package com.tracenet.service;

import com.tracenet.api.investigation.dto.CreateInvestigationRequest;
import com.tracenet.api.investigation.dto.InvestigationResponse;
import com.tracenet.api.investigation.dto.UpdateInvestigationRequest;
import com.tracenet.auth.UserPrincipal;
import com.tracenet.domain.ai.AiConversation;
import com.tracenet.domain.ai.AiConversationRepository;
import com.tracenet.domain.ai.AiMessage;
import com.tracenet.domain.ai.AiMessageRepository;
import com.tracenet.domain.ai.AiMessageRole;
import com.tracenet.domain.alert.Alert;
import com.tracenet.domain.alert.AlertRepository;
import com.tracenet.domain.entity.ForensicEntity;
import com.tracenet.domain.entity.ForensicEntityRepository;
import com.tracenet.domain.event.ForensicEvent;
import com.tracenet.domain.event.ForensicEventRepository;
import com.tracenet.domain.evidence.Evidence;
import com.tracenet.domain.evidence.EvidenceFileType;
import com.tracenet.domain.evidence.EvidenceRepository;
import com.tracenet.domain.evidence.ProcessingJob;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.domain.report.ReportType;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import com.tracenet.service.ai.AiAssistantService;
import com.tracenet.service.ai.AiInvestigationIntelligenceService;
import com.tracenet.service.ai.CitationValidator;
import com.tracenet.service.analysis.AnalysisService;
import com.tracenet.service.evidence.EvidenceIngestionWorker;
import com.tracenet.service.job.ProcessingJobService;
import com.tracenet.service.report.ReportGenerationService;
import com.tracenet.service.storage.CasStorageService;
import com.tracenet.service.storage.StoredEvidence;
import com.tracenet.service.threat.ThreatAssessmentService;
import com.tracenet.service.threatintel.IocExtractionService;
import com.tracenet.domain.threatintel.*;
import org.springframework.beans.factory.annotation.Autowired;
import java.math.BigDecimal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Profile;
import org.springframework.context.event.EventListener;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Component
@Profile("local")
public class DemoDataSeeder {

    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);

    private static final String CASE1_TITLE = "INC-2026-001 — Bastion SSH Brute Force & Lateral Pivot";
    private static final String CASE2_TITLE = "INC-2026-002 — Suspicious Outbound DNS Beaconing";

    private static final String CASE1_AUTH_LOG = """
            Dec 31 12:15:01 bastion-01 sshd[4401]: Failed password for invalid user admin from 203.0.113.45 port 51201 ssh2
            Dec 31 12:15:08 bastion-01 sshd[4402]: Failed password for invalid user root from 203.0.113.45 port 51204 ssh2
            Dec 31 12:15:15 bastion-01 sshd[4403]: Invalid user deploy from 203.0.113.45 port 51209 ssh2
            Dec 31 12:15:24 bastion-01 sshd[4404]: Failed password for ops_admin from 203.0.113.45 port 51212 ssh2
            Dec 31 12:15:31 bastion-01 sshd[4405]: Failed password for ops_admin from 203.0.113.45 port 51218 ssh2
            Dec 31 12:15:40 bastion-01 sshd[4406]: Failed password for ops_admin from 203.0.113.45 port 51225 ssh2
            Dec 31 12:16:02 bastion-01 sshd[4410]: Accepted password for ops_admin from 203.0.113.45 port 51233 ssh2
            Dec 31 12:16:03 bastion-01 sshd[4410]: pam_unix(sshd:session): session opened for user ops_admin
            Dec 31 12:16:45 bastion-01 sudo: ops_admin : TTY=pts/0 ; PWD=/home/ops_admin ; USER=root ; COMMAND=/usr/bin/ss -tulpn
            Dec 31 12:17:12 bastion-01 sudo: ops_admin : TTY=pts/0 ; PWD=/home/ops_admin ; USER=root ; COMMAND=/usr/bin/cat /etc/hosts
            Dec 31 12:18:05 db-internal-01 sshd[8821]: Accepted publickey for ops_admin from 10.10.1.10 port 49812 ssh2
            Dec 31 12:18:06 db-internal-01 sshd[8821]: pam_unix(sshd:session): session opened for user ops_admin
            """;

    private static final String CASE1_NETWORK_JSONL = """
            {"timestamp":"2026-12-31T12:15:01Z","event_type":"AUTH_FAILED","category":"AUTHENTICATION","severity":"MEDIUM","source_ip":"203.0.113.45","destination_ip":"10.10.1.10","username":"admin","hostname":"bastion-01","action":"LOGIN","outcome":"FAILURE","port":22,"protocol":"TCP","sensor":"fw-edge-01"}
            {"timestamp":"2026-12-31T12:15:24Z","event_type":"AUTH_FAILED","category":"AUTHENTICATION","severity":"HIGH","source_ip":"203.0.113.45","destination_ip":"10.10.1.10","username":"ops_admin","hostname":"bastion-01","action":"LOGIN","outcome":"FAILURE","port":22,"protocol":"TCP","sensor":"fw-edge-01"}
            {"timestamp":"2026-12-31T12:15:40Z","event_type":"AUTH_FAILED","category":"AUTHENTICATION","severity":"HIGH","source_ip":"203.0.113.45","destination_ip":"10.10.1.10","username":"ops_admin","hostname":"bastion-01","action":"LOGIN","outcome":"FAILURE","port":22,"protocol":"TCP","sensor":"fw-edge-01"}
            {"timestamp":"2026-12-31T12:16:02Z","event_type":"SSH_SESSION_OPENED","category":"AUTHENTICATION","severity":"HIGH","source_ip":"203.0.113.45","destination_ip":"10.10.1.10","username":"ops_admin","hostname":"bastion-01","action":"LOGIN","outcome":"SUCCESS","port":22,"protocol":"TCP","sensor":"fw-edge-01"}
            {"timestamp":"2026-12-31T12:18:04Z","event_type":"SSH_LATERAL_PIVOT","category":"NETWORK","severity":"CRITICAL","source_ip":"10.10.1.10","destination_ip":"10.10.2.25","username":"ops_admin","hostname":"db-internal-01","action":"CONNECT","outcome":"SUCCESS","port":22,"protocol":"TCP","sensor":"ids-core-01"}
            {"timestamp":"2026-12-31T12:19:15Z","event_type":"DNS_QUERY","category":"DNS","severity":"MEDIUM","source_ip":"10.10.2.25","domain":"telemetry-sync.example.net","username":"ops_admin","hostname":"db-internal-01","action":"QUERY","outcome":"SUCCESS","protocol":"UDP","port":53,"sensor":"dns-resolver-01"}
            {"timestamp":"2026-12-31T12:19:18Z","event_type":"NETWORK_EXFIL_BEACON","category":"NETWORK","severity":"CRITICAL","source_ip":"10.10.2.25","destination_ip":"198.51.100.77","domain":"telemetry-sync.example.net","username":"ops_admin","hostname":"db-internal-01","action":"CONNECT","outcome":"SUCCESS","port":443,"protocol":"TCP","bytes_out":4829104,"sensor":"fw-edge-01"}
            """;

    private static final String CASE1_NETWORK_CSV = """
            timestamp,event_type,source_ip,destination_ip,username,hostname,domain,action,outcome,severity,message
            2026-12-31T12:15:02Z,AUTH_FAILED,203.0.113.45,10.10.1.10,admin,bastion-01,,LOGIN,FAILURE,MEDIUM,"SSH login attempt rejected by bastion-01"
            2026-12-31T12:15:25Z,AUTH_FAILED,203.0.113.45,10.10.1.10,ops_admin,bastion-01,,LOGIN,FAILURE,HIGH,"Repeated SSH password failure for ops_admin"
            2026-12-31T12:16:03Z,SSH_SESSION_OPENED,203.0.113.45,10.10.1.10,ops_admin,bastion-01,,LOGIN,SUCCESS,HIGH,"Interactive SSH session established"
            2026-12-31T12:18:07Z,SSH_LATERAL_PIVOT,10.10.1.10,10.10.2.25,ops_admin,db-internal-01,,CONNECT,SUCCESS,CRITICAL,"Internal SSH pivot from bastion-01 to db-internal-01"
            2026-12-31T12:19:16Z,DNS_QUERY,10.10.2.25,,ops_admin,db-internal-01,telemetry-sync.example.net,QUERY,SUCCESS,MEDIUM,"Resolved external telemetry domain"
            2026-12-31T12:19:20Z,NETWORK_CONNECTION,10.10.2.25,198.51.100.77,ops_admin,db-internal-01,telemetry-sync.example.net,CONNECT,SUCCESS,CRITICAL,"Outbound HTTPS transfer to 198.51.100.77"
            """;

    private static final String CASE2_DNS_JSONL = """
            {"timestamp":"2026-12-31T08:00:00Z","event_type":"DNS_QUERY","category":"DNS","severity":"LOW","source_ip":"10.20.4.18","hostname":"wkstn-fin-04","domain":"update-cdn.example.org","action":"QUERY","outcome":"SUCCESS","protocol":"UDP","port":53}
            {"timestamp":"2026-12-31T08:05:01Z","event_type":"DNS_QUERY","category":"DNS","severity":"MEDIUM","source_ip":"10.20.4.18","hostname":"wkstn-fin-04","domain":"update-cdn.example.org","action":"QUERY","outcome":"SUCCESS","protocol":"UDP","port":53}
            {"timestamp":"2026-12-31T08:10:00Z","event_type":"DNS_QUERY","category":"DNS","severity":"MEDIUM","source_ip":"10.20.4.18","hostname":"wkstn-fin-04","domain":"update-cdn.example.org","action":"QUERY","outcome":"SUCCESS","protocol":"UDP","port":53}
            {"timestamp":"2026-12-31T08:10:04Z","event_type":"NETWORK_CONNECTION","category":"NETWORK","severity":"MEDIUM","source_ip":"10.20.4.18","destination_ip":"192.0.2.120","hostname":"wkstn-fin-04","domain":"update-cdn.example.org","action":"CONNECT","outcome":"SUCCESS","protocol":"TCP","port":443}
            {"timestamp":"2026-12-31T08:15:02Z","event_type":"NETWORK_CONNECTION","category":"NETWORK","severity":"HIGH","source_ip":"10.20.4.18","destination_ip":"192.0.2.120","hostname":"wkstn-fin-04","domain":"update-cdn.example.org","action":"CONNECT","outcome":"SUCCESS","protocol":"TCP","port":443,"bytes_out":128400}
            """;

    private final UserRepository userRepository;
    private final InvestigationRepository investigationRepository;
    private final InvestigationService investigationService;
    private final CasStorageService casStorageService;
    private final EvidenceRepository evidenceRepository;
    private final ProcessingJobService processingJobService;
    private final EvidenceIngestionWorker ingestionWorker;
    private final AnalysisService analysisService;
    private final ThreatAssessmentService threatAssessmentService;
    private final AiAssistantService aiAssistantService;
    private final AiConversationRepository conversationRepository;
    private final AiMessageRepository messageRepository;
    private final CitationValidator citationValidator;
    private final ReportGenerationService reportGenerationService;
    private final ForensicEventRepository eventRepository;
    private final ForensicEntityRepository entityRepository;
    private final AlertRepository alertRepository;

    private IocExtractionService iocExtractionService;
    private ThreatIndicatorRepository indicatorRepository;
    private ThreatIntelEnrichmentRepository enrichmentRepository;
    private AiInvestigationIntelligenceService aiIntelligenceService;

    @Autowired(required = false)
    public void setExtendedPhaseServices(
            IocExtractionService iocExtractionService,
            ThreatIndicatorRepository indicatorRepository,
            ThreatIntelEnrichmentRepository enrichmentRepository,
            AiInvestigationIntelligenceService aiIntelligenceService
    ) {
        this.iocExtractionService = iocExtractionService;
        this.indicatorRepository = indicatorRepository;
        this.enrichmentRepository = enrichmentRepository;
        this.aiIntelligenceService = aiIntelligenceService;
    }

    public DemoDataSeeder(
            UserRepository userRepository,
            InvestigationRepository investigationRepository,
            InvestigationService investigationService,
            CasStorageService casStorageService,
            EvidenceRepository evidenceRepository,
            ProcessingJobService processingJobService,
            EvidenceIngestionWorker ingestionWorker,
            AnalysisService analysisService,
            ThreatAssessmentService threatAssessmentService,
            AiAssistantService aiAssistantService,
            AiConversationRepository conversationRepository,
            AiMessageRepository messageRepository,
            CitationValidator citationValidator,
            ReportGenerationService reportGenerationService,
            ForensicEventRepository eventRepository,
            ForensicEntityRepository entityRepository,
            AlertRepository alertRepository
    ) {
        this.userRepository = userRepository;
        this.investigationRepository = investigationRepository;
        this.investigationService = investigationService;
        this.casStorageService = casStorageService;
        this.evidenceRepository = evidenceRepository;
        this.processingJobService = processingJobService;
        this.ingestionWorker = ingestionWorker;
        this.analysisService = analysisService;
        this.threatAssessmentService = threatAssessmentService;
        this.aiAssistantService = aiAssistantService;
        this.conversationRepository = conversationRepository;
        this.messageRepository = messageRepository;
        this.citationValidator = citationValidator;
        this.reportGenerationService = reportGenerationService;
        this.eventRepository = eventRepository;
        this.entityRepository = entityRepository;
        this.alertRepository = alertRepository;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void seedDemoData() {
        Optional<User> adminOpt = userRepository.findByUsername("admin");
        if (adminOpt.isEmpty()) {
            log.info("DemoDataSeeder skipped: 'admin' user not found (set TRACENET_DEV_ADMIN_PASSWORD to enable demo seeding).");
            return;
        }
        UserPrincipal admin = UserPrincipal.create(adminOpt.get());

        boolean case1Exists = investigationRepository.findAll().stream()
                .anyMatch(inv -> CASE1_TITLE.equals(inv.getTitle()));
        if (!case1Exists) {
            seedCase1(admin);
        } else {
            log.info("DemoDataSeeder: '{}' already exists, skipping.", CASE1_TITLE);
        }

        boolean case2Exists = investigationRepository.findAll().stream()
                .anyMatch(inv -> CASE2_TITLE.equals(inv.getTitle()));
        if (!case2Exists) {
            seedCase2(admin);
        } else {
            log.info("DemoDataSeeder: '{}' already exists, skipping.", CASE2_TITLE);
        }
    }

    private void seedCase1(UserPrincipal admin) {
        try {
            InvestigationResponse created = investigationService.createInvestigation(
                    new CreateInvestigationRequest(
                            CASE1_TITLE,
                            "External SSH brute-force campaign from 203.0.113.45 targeting bastion-01, followed by compromised ops_admin login, sudo privilege discovery, internal pivot to db-internal-01, and outbound HTTPS beacon to telemetry-sync.example.net (198.51.100.77).",
                            InvestigationPriority.CRITICAL,
                            Instant.parse("2026-12-31T12:15:01Z")
                    ),
                    admin, "127.0.0.1", "DemoDataSeeder"
            );
            UUID invId = created.id();

            investigationService.updateInvestigation(
                    invId,
                    new UpdateInvestigationRequest(null, null, InvestigationStatus.ACTIVE, null, null),
                    admin, "127.0.0.1", "DemoDataSeeder"
            );

            ingestAndProcess(invId, admin.getId(), "auth_sample.log", "text/plain",
                    EvidenceFileType.AUTH_LOG, "bastion-01 /var/log/auth.log",
                    "SSH authentication and sudo audit trail", CASE1_AUTH_LOG);
            ingestAndProcess(invId, admin.getId(), "network_sample.jsonl", "application/x-ndjson",
                    EvidenceFileType.JSON, "fw-edge-01 / ids-core-01",
                    "Correlated network, DNS, and lateral pivot telemetry", CASE1_NETWORK_JSONL);
            ingestAndProcess(invId, admin.getId(), "network_sample.csv", "text/csv",
                    EvidenceFileType.CSV, "siem-export-01",
                    "Cross-sensor CSV telemetry export", CASE1_NETWORK_CSV);

            var analysis = analysisService.runAnalysisPass(invId, admin.getId(), "127.0.0.1", "DemoDataSeeder");
            var threat = threatAssessmentService.assessInvestigation(invId, admin.getId(), "127.0.0.1", "DemoDataSeeder");
            seedSyntheticDemoThreatIntel(invId);
            if (aiIntelligenceService != null) {
                aiIntelligenceService.generateHypotheses(invId, admin.getId());
            }
            int aiMessages = seedCase1Conversation(invId, admin.getId());
            var report = reportGenerationService.generateReport(
                    invId, ReportType.EXECUTIVE_SUMMARY,
                    "INC-2026-001 Executive Forensic Summary",
                    admin.getId(), "127.0.0.1", "DemoDataSeeder"
            );

            log.info("DemoDataSeeder created Case 1 ({}): {} events, {} entities, {} relationships, {} obs groups, {} alerts (risk={}/100 {}), {} AI messages, PDF {} ({} bytes).",
                    created.referenceCode(), analysis.eventsAnalyzed(), analysis.entitiesUpserted(),
                    analysis.relationshipsCorrelated(), analysis.observationGroupsCreated(),
                    threat.totalAlerts(), threat.riskScore(), threat.overallSeverity(),
                    aiMessages, report.sha256Hash().substring(0, 12), report.fileSizeBytes());
        } catch (Exception ex) {
            log.error("DemoDataSeeder failed while seeding Case 1", ex);
        }
    }

    private void seedCase2(UserPrincipal admin) {
        try {
            InvestigationResponse created = investigationService.createInvestigation(
                    new CreateInvestigationRequest(
                            CASE2_TITLE,
                            "Periodic 5-minute DNS queries from finance workstation wkstn-fin-04 (10.20.4.18) to update-cdn.example.org followed by outbound HTTPS transfers to 192.0.2.120.",
                            InvestigationPriority.MEDIUM,
                            Instant.parse("2026-12-31T08:00:00Z")
                    ),
                    admin, "127.0.0.1", "DemoDataSeeder"
            );
            UUID invId = created.id();

            ingestAndProcess(invId, admin.getId(), "dns_beacon_sample.jsonl", "application/x-ndjson",
                    EvidenceFileType.JSON, "dns-resolver-02",
                    "Workstation DNS and outbound HTTPS telemetry", CASE2_DNS_JSONL);

            var analysis = analysisService.runAnalysisPass(invId, admin.getId(), "127.0.0.1", "DemoDataSeeder");
            var threat = threatAssessmentService.assessInvestigation(invId, admin.getId(), "127.0.0.1", "DemoDataSeeder");
            seedSyntheticDemoThreatIntel(invId);
            if (aiIntelligenceService != null) {
                aiIntelligenceService.generateHypotheses(invId, admin.getId());
            }

            log.info("DemoDataSeeder created Case 2 ({}): {} events, {} entities, {} relationships, {} alerts (risk={}/100 {}).",
                    created.referenceCode(), analysis.eventsAnalyzed(), analysis.entitiesUpserted(),
                    analysis.relationshipsCorrelated(), threat.totalAlerts(),
                    threat.riskScore(), threat.overallSeverity());
        } catch (Exception ex) {
            log.error("DemoDataSeeder failed while seeding Case 2", ex);
        }
    }

    private void ingestAndProcess(
            UUID investigationId,
            UUID uploadedById,
            String fileName,
            String mimeType,
            EvidenceFileType fileType,
            String sourceAttribution,
            String description,
            String content
    ) throws IOException {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        StoredEvidence stored = casStorageService.store(new ByteArrayInputStream(bytes), investigationId);
        if (evidenceRepository.existsByInvestigationIdAndSha256Hash(investigationId, stored.sha256Hash())) {
            return;
        }
        Evidence evidence = evidenceRepository.save(new Evidence(
                investigationId, fileName, stored.sizeBytes(), fileType, mimeType,
                stored.sha256Hash(), stored.relativeCasPath(), sourceAttribution, description, uploadedById
        ));
        processingJobService.enqueue(evidence.getId(), investigationId);

        String seederWorker = "demo-seeder";
        Optional<ProcessingJob> claimed;
        while ((claimed = processingJobService.claimNextJob(seederWorker, Duration.ofMinutes(5))).isPresent()) {
            ingestionWorker.processJob(claimed.get(), seederWorker);
        }
    }

    private int seedCase1Conversation(UUID invId, UUID adminId) {
        var convResp = aiAssistantService.createConversation(invId, adminId, "Initial Triage — Bastion Breach");
        AiConversation conversation = conversationRepository.findById(convResp.id()).orElseThrow();

        List<Alert> alerts = alertRepository.findByInvestigationIdOrderByRiskScoreDescCreatedAtDesc(invId);
        List<ForensicEntity> entities = entityRepository
                .findByInvestigationIdOrderByRiskScoreDescOccurrenceCountDesc(invId);
        List<ForensicEvent> events = eventRepository
                .findByInvestigationIdOrderByTimestampUtcDesc(invId, PageRequest.of(0, 5))
                .getContent();

        String alertTag = alerts.isEmpty() ? "" : " [alert:" + alerts.get(0).getId() + "]";
        String entityTag = entities.isEmpty() ? "" : " [entity:" + entities.get(0).getId() + "]";
        String eventTag = events.isEmpty() ? "" : " [event:" + events.get(0).getId() + "]";

        messageRepository.save(new AiMessage(
                conversation.getId(),
                AiMessageRole.USER,
                "Summarize the attack chain observed on bastion-01 and highlight the highest-risk indicators.",
                "[]", 0, null
        ));

        String assistantReply1 = String.format(
                "Verified Facts:\n"
                        + "- Repeated SSH failures originated from external IP 203.0.113.45%s against bastion-01, matching brute-force detection%s.\n"
                        + "- Following the failures, account ops_admin authenticated successfully and executed sudo commands before connecting to db-internal-01.\n"
                        + "- Subsequent outbound telemetry to telemetry-sync.example.net (198.51.100.77) was recorded%s.\n\n"
                        + "Recommended Next Steps:\n"
                        + "- Rotate ops_admin credentials and inspect authorized_keys on bastion-01 and db-internal-01.\n"
                        + "- Block outbound egress to 198.51.100.77 and verify firewall logs.",
                entityTag, alertTag, eventTag
        );

        CitationValidator.ValidationResult validated1 = citationValidator.validateAndStrip(invId, assistantReply1);
        messageRepository.save(new AiMessage(
                conversation.getId(),
                AiMessageRole.ASSISTANT,
                validated1.sanitizedContent(),
                toCitationsJson(validated1.verifiedCitations()),
                validated1.unverifiedStripped(),
                "tracenet-demo-grounded-v1"
        ));

        messageRepository.save(new AiMessage(
                conversation.getId(),
                AiMessageRole.USER,
                "Are the duplicate network sensor alerts inflating the risk score?",
                "[]", 0, null
        ));

        String assistantReply2 = "No — cross-sensor duplicate observations between network_sample.jsonl and network_sample.csv "
                + "are linked inside event_observation_groups and damped logarithmically per rule cap (R-AUTH-001 is capped at 45.0 MEDIUM). "
                + "The elevated case risk score is driven by the verified multi-stage causal pivot chain (brute force -> valid login -> internal pivot)"
                + alertTag + ".";

        CitationValidator.ValidationResult validated2 = citationValidator.validateAndStrip(invId, assistantReply2);
        messageRepository.save(new AiMessage(
                conversation.getId(),
                AiMessageRole.ASSISTANT,
                validated2.sanitizedContent(),
                toCitationsJson(validated2.verifiedCitations()),
                validated2.unverifiedStripped(),
                "tracenet-demo-grounded-v1"
        ));

        return 4;
    }

    /**
     * Populates explicitly labeled SYNTHETIC local demo threat intelligence records on
     * RFC 5737 reserved documentation IPs without making any external network calls.
     */
    private void seedSyntheticDemoThreatIntel(UUID invId) {
        if (iocExtractionService == null || indicatorRepository == null || enrichmentRepository == null) {
            return;
        }
        iocExtractionService.extractForInvestigation(invId);
        List<ThreatIndicator> indicators = indicatorRepository.findByInvestigationId(invId);
        Instant now = Instant.now();
        Instant expires = now.plus(Duration.ofHours(24));

        for (ThreatIndicator ind : indicators) {
            String val = ind.getNormalizedValue();
            if ("203.0.113.45".equals(val)) {
                saveSyntheticEnrichment(invId, ind.getId(), "ABUSEIPDB", "demo-synthetic:abuseipdb:203.0.113.45",
                        ProviderResponseStatus.SUCCESS, IntelVerdict.MALICIOUS, 88, new BigDecimal("0.88"),
                        new BigDecimal("0.85"), "[\"synthetic-demo\",\"ssh-brute-force\"]", "[\"ip-abuse\"]", "[]", "[\"T1110\"]",
                        "{\"syntheticDemoData\":true,\"note\":\"Local demo fixture only — not genuine provider data\"}", now, expires, null);
                saveSyntheticEnrichment(invId, ind.getId(), "VIRUSTOTAL", "demo-synthetic:vt:203.0.113.45",
                        ProviderResponseStatus.SUCCESS, IntelVerdict.BENIGN, 0, new BigDecimal("0.72"),
                        new BigDecimal("0.90"), "[\"synthetic-demo\"]", "[]", "[]", "[]",
                        "{\"syntheticDemoData\":true,\"note\":\"Conflicting demo fixture illustrating provider disagreement\"}", now, expires, null);
                ind.setAggregateVerdict(IntelVerdict.CONFLICTING);
                ind.setAggregateConfidence(new BigDecimal("0.80"));
                ind.setHasProviderConflict(true);
                ind.setEnrichmentStatus(EnrichmentStatus.COMPLETED);
                ind.setLastEnrichedAt(now);
                indicatorRepository.save(ind);
            } else if ("198.51.100.77".equals(val)) {
                saveSyntheticEnrichment(invId, ind.getId(), "URLHAUS", "demo-synthetic:urlhaus:198.51.100.77",
                        ProviderResponseStatus.SUCCESS, IntelVerdict.MALICIOUS, null, null,
                        new BigDecimal("0.85"), "[\"synthetic-demo\",\"c2-beacon\"]", "[\"malware-distribution\"]", "[\"demo-beacon\"]", "[\"T1071.001\"]",
                        "{\"syntheticDemoData\":true,\"note\":\"Local demo fixture only — not genuine provider data\"}", now, expires, null);
                ind.setAggregateVerdict(IntelVerdict.MALICIOUS);
                ind.setAggregateConfidence(null);
                ind.setHasProviderConflict(false);
                ind.setEnrichmentStatus(EnrichmentStatus.COMPLETED);
                ind.setLastEnrichedAt(now);
                indicatorRepository.save(ind);
            } else if ("192.0.2.120".equals(val)) {
                saveSyntheticEnrichment(invId, ind.getId(), "ALIENVAULT_OTX", "demo-synthetic:otx:192.0.2.120",
                        ProviderResponseStatus.NO_DATA, IntelVerdict.NO_INTELLIGENCE, null, null,
                        new BigDecimal("0.75"), "[\"synthetic-demo\"]", "[]", "[]", "[]",
                        "{\"syntheticDemoData\":true,\"note\":\"Demonstrates NO_DATA is not a clean/benign verdict\"}", now, expires, null);
                ind.setAggregateVerdict(IntelVerdict.NO_INTELLIGENCE);
                ind.setAggregateConfidence(null);
                ind.setHasProviderConflict(false);
                ind.setEnrichmentStatus(EnrichmentStatus.COMPLETED);
                ind.setLastEnrichedAt(now);
                indicatorRepository.save(ind);
            }
        }
    }

    private void saveSyntheticEnrichment(
            UUID invId,
            UUID indicatorId,
            String provider,
            String refId,
            ProviderResponseStatus status,
            IntelVerdict verdict,
            Integer repScore,
            BigDecimal confScore,
            BigDecimal reliability,
            String tags,
            String categories,
            String families,
            String mitre,
            String summary,
            Instant retrievedAt,
            Instant expiresAt,
            String error
    ) {
        if (enrichmentRepository.findByIndicatorIdAndProviderName(indicatorId, provider).isPresent()) {
            return;
        }
        ThreatIntelEnrichment e = new ThreatIntelEnrichment();
        e.setInvestigationId(invId);
        e.setIndicatorId(indicatorId);
        e.setProviderName(provider);
        e.setProviderReferenceId(refId);
        e.setOriginClassification(IntelligenceOrigin.EXTERNAL_INTELLIGENCE);
        e.setResponseStatus(status);
        e.setVerdict(verdict);
        e.setReputationScore(repScore);
        e.setConfidenceScore(confScore);
        e.setSourceReliability(reliability);
        e.setTags(tags);
        e.setThreatCategories(categories);
        e.setMalwareFamilies(families);
        e.setMitreTechniques(mitre);
        e.setRawSummary(summary);
        e.setRetrievedAt(retrievedAt);
        e.setExpiresAt(expiresAt);
        e.setErrorMessage(error);
        enrichmentRepository.save(e);
    }

    private String toCitationsJson(List<CitationValidator.VerifiedCitation> citations) {
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(citations);
        } catch (Exception ex) {
            return "[]";
        }
    }
}
