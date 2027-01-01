package com.tracenet.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(ThreatIntelProperties.class)
public class ThreatIntelConfig {
}
