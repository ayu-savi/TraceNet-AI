package com.tracenet.api.system;

import com.tracenet.api.common.ApiResponse;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringBootVersion;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class HealthController {

    private final Environment environment;
    private final JdbcTemplate jdbcTemplate;
    private final ObjectProvider<Flyway> flywayProvider;

    @Value("${spring.application.name:tracenet-ai}")
    private String applicationName;

    public HealthController(
            Environment environment,
            JdbcTemplate jdbcTemplate,
            ObjectProvider<Flyway> flywayProvider
    ) {
        this.environment = environment;
        this.jdbcTemplate = jdbcTemplate;
        this.flywayProvider = flywayProvider;
    }

    @GetMapping("/health")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getHealth() {
        String driver = environment.getProperty("spring.datasource.driver-class-name", "");
        String database = driver.contains("h2")
                ? "H2 (PostgreSQL Mode)"
                : driver.contains("postgresql")
                    ? "PostgreSQL"
                    : "Unknown";

        String[] activeProfiles = environment.getActiveProfiles();
        String profile = activeProfiles.length > 0 ? String.join(",", activeProfiles) : "default";

        String dbStatus = checkDatabaseStatus();
        String schemaVersion = resolveSchemaVersion();
        String overallStatus = "UP".equals(dbStatus) ? "UP" : "DOWN";

        String springBootVersion = SpringBootVersion.getVersion();
        String springSecurityVersion = SpringSecurityCoreVersion.getVersion();

        Map<String, Object> telemetry = new LinkedHashMap<>();
        telemetry.put("platform", "TraceNet AI Digital Forensics Platform");
        telemetry.put("framework", "Spring Boot " + (springBootVersion != null ? springBootVersion : "3.4.3"));
        telemetry.put("database", database);
        telemetry.put("databaseStatus", dbStatus);
        telemetry.put("schemaVersion", schemaVersion);
        telemetry.put("security", "Spring Security " + (springSecurityVersion != null ? springSecurityVersion : "unknown") + " Stateless JWT");

        Map<String, Object> healthInfo = new LinkedHashMap<>();
        healthInfo.put("status", overallStatus);
        healthInfo.put("service", applicationName);
        healthInfo.put("profile", profile);
        healthInfo.put("version", "1.0.0-SNAPSHOT");
        healthInfo.put("timestamp", Instant.now().toString());
        healthInfo.put("telemetry", telemetry);

        HttpStatus httpStatus = "UP".equals(overallStatus) ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE;
        return ResponseEntity.status(httpStatus).body(ApiResponse.ok(healthInfo));
    }

    private String checkDatabaseStatus() {
        try {
            Integer result = jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            return Integer.valueOf(1).equals(result) ? "UP" : "DOWN";
        } catch (Exception ex) {
            return "DOWN";
        }
    }

    private String resolveSchemaVersion() {
        Flyway flyway = flywayProvider.getIfAvailable();
        if (flyway != null) {
            try {
                MigrationInfo current = flyway.info().current();
                if (current != null && current.getVersion() != null) {
                    return "V" + current.getVersion().getVersion();
                }
                return "NONE";
            } catch (Exception ex) {
                return "UNKNOWN";
            }
        }
        String ddlAuto = environment.getProperty("spring.jpa.hibernate.ddl-auto", "none");
        return "HIBERNATE-" + ddlAuto.toUpperCase();
    }
}
