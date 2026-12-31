package com.tracenet.integration;

import com.tracenet.domain.evidence.*;
import com.tracenet.domain.investigation.Investigation;
import com.tracenet.domain.investigation.InvestigationPriority;
import com.tracenet.domain.investigation.InvestigationRepository;
import com.tracenet.domain.investigation.InvestigationStatus;
import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import com.tracenet.service.job.ProcessingJobService;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@TestPropertySource(properties = {
        "spring.jpa.hibernate.ddl-auto=validate",
        "spring.jpa.database-platform=org.hibernate.dialect.PostgreSQLDialect",
        "spring.flyway.enabled=true",
        "spring.flyway.locations=classpath:db/migration",
        "spring.datasource.driver-class-name=org.postgresql.Driver",
        "tracenet.security.jwt.secret=dGVzdC1vbmx5LWp3dC1zZWNyZXQta2V5LWZvci10cmFjZW5ldC1haS0yNTY=",
        "tracenet.security.jwt.expiration-ms=3600000"
})
class PostgresFlywayIntegrationTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:18-alpine")
            .withDatabaseName("tracenet_it")
            .withUsername("tracenet_it")
            .withPassword("tracenet_it_pass");

    @Autowired
    private Flyway flyway;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private InvestigationRepository investigationRepository;

    @Autowired
    private EvidenceRepository evidenceRepository;

    @Autowired
    private ProcessingJobService processingJobService;

    @Test
    @DisplayName("Flyway V1-V6 migrations validate schema and health endpoint reports PostgreSQL UP")
    void flywayMigrationsAndHealthCheckPassOnPostgres() throws Exception {
        assertThat(flyway.info().current()).isNotNull();
        assertThat(flyway.info().current().getVersion().getVersion()).isEqualTo("6");

        mockMvc.perform(get("/api/v1/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("UP"))
                .andExpect(jsonPath("$.data.telemetry.database").value("PostgreSQL"))
                .andExpect(jsonPath("$.data.telemetry.databaseStatus").value("UP"))
                .andExpect(jsonPath("$.data.telemetry.schemaVersion").value("V6"));
    }

    @Test
    @DisplayName("ProcessingJobService claims queued job via PostgreSQL FOR UPDATE SKIP LOCKED")
    void claimNextJobWorksWithSkipLockedOnPostgres() {
        User user = userRepository.save(new User(
                "pg_worker_test",
                "pg_worker@tracenet.local",
                "hashed_secret_placeholder",
                "PG Worker Test",
                Role.ROLE_INVESTIGATOR
        ));

        Investigation inv = investigationRepository.save(new Investigation(
                "CASE-2026-9999",
                "Postgres Integration Case",
                "Verifies Flyway V3 processing_jobs native claim query",
                InvestigationStatus.OPEN,
                InvestigationPriority.MEDIUM,
                user.getId(),
                null
        ));

        Evidence evidence = evidenceRepository.save(new Evidence(
                inv.getId(),
                "sample.log",
                128L,
                EvidenceFileType.AUTH_LOG,
                "text/plain",
                "a".repeat(64),
                "aa/aa/" + "a".repeat(64),
                "integration-test",
                "test blob",
                user.getId()
        ));

        ProcessingJob queued = processingJobService.enqueue(evidence.getId(), inv.getId());
        Optional<ProcessingJob> claimed = processingJobService.claimNextJob("it-worker-1", Duration.ofMinutes(5));

        assertThat(claimed).isPresent();
        assertThat(claimed.get().getId()).isEqualTo(queued.getId());
        assertThat(claimed.get().getStatus()).isEqualTo(JobStatus.RUNNING);
        assertThat(claimed.get().getLockedBy()).isEqualTo("it-worker-1");
    }
}
