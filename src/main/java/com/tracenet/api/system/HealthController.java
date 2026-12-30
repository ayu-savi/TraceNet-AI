package com.tracenet.api.system;

import com.tracenet.api.common.ApiResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringBootVersion;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.SpringSecurityCoreVersion;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class HealthController {

    private final Environment environment;

    @Value("${spring.application.name:tracenet-ai}")
    private String applicationName;

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    public HealthController(Environment environment) {
        this.environment = environment;
    }

    @GetMapping("/health")
    public ResponseEntity<ApiResponse<Map<String, Object>>> getHealth() {
        String driver = environment.getProperty("spring.datasource.driver-class-name", "");
        String database = driver.contains("h2")
                ? "H2 (PostgreSQL Mode)"
                : driver.contains("postgresql")
                    ? "PostgreSQL"
                    : "Unknown";

        String springBootVersion = SpringBootVersion.getVersion();
        String springSecurityVersion = SpringSecurityCoreVersion.getVersion();

        Map<String, Object> healthInfo = Map.of(
            "status", "UP",
            "service", applicationName,
            "profile", activeProfile,
            "version", "1.0.0-SNAPSHOT",
            "timestamp", Instant.now().toString(),
            "telemetry", Map.of(
                "platform", "TraceNet AI Digital Forensics Platform",
                "framework", "Spring Boot " + (springBootVersion != null ? springBootVersion : "3.4.3"),
                "database", database,
                "security", "Spring Security " + (springSecurityVersion != null ? springSecurityVersion : "unknown") + " Stateless JWT"
            )
        );
        return ResponseEntity.ok(ApiResponse.ok(healthInfo));
    }
}
