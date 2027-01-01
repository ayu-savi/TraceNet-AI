package com.tracenet.service.threat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class MitreAttackMapperTest {

    private final MitreAttackMapper mapper = new MitreAttackMapper();

    @Test
    @DisplayName("Should map all 4 deterministic correlation rules to MITRE ATT&CK techniques")
    void shouldMapAllKnownRules() {
        assertThat(mapper.mapRule("R-AUTH-001").techniqueId()).isEqualTo("T1110");
        assertThat(mapper.mapRule("r-auth-002").techniqueId()).isEqualTo("T1078");
        assertThat(mapper.mapRule("R-PIVOT-001").techniqueId()).isEqualTo("T1021");
        assertThat(mapper.mapRule("R-NET-001").techniqueId()).isEqualTo("T1071");
        assertThat(mapper.getAllMappings()).containsKeys("R-AUTH-001", "R-AUTH-002", "R-PIVOT-001", "R-NET-001");
    }

    @Test
    @DisplayName("Should fall back cleanly for null or unknown rule codes")
    void shouldFallbackForUnknownOrNullRule() {
        assertThat(mapper.mapRule(null).techniqueId()).isEqualTo("T1082");
        assertThat(mapper.mapRule("R-UNKNOWN-999").techniqueId()).isEqualTo("T1082");
    }
}
