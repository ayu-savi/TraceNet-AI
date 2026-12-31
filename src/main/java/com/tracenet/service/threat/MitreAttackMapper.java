package com.tracenet.service.threat;

import org.springframework.stereotype.Component;

import java.util.Map;

@Component
public class MitreAttackMapper {

    public record MitreTechnique(
            String tactic,
            String techniqueId,
            String techniqueName,
            String alertTitle
    ) {}

    private static final Map<String, MitreTechnique> RULE_MAPPING = Map.of(
            "R-AUTH-001", new MitreTechnique(
                    "Credential Access",
                    "T1110",
                    "Brute Force",
                    "Brute Force Authentication Spike Detected"
            ),
            "R-AUTH-002", new MitreTechnique(
                    "Defense Evasion / Initial Access",
                    "T1078",
                    "Valid Accounts",
                    "Successful Login Following Authentication Failures"
            ),
            "R-PIVOT-001", new MitreTechnique(
                    "Lateral Movement",
                    "T1021",
                    "Remote Services",
                    "Suspected Lateral Movement / Remote Service Pivot"
            ),
            "R-NET-001", new MitreTechnique(
                    "Command and Control",
                    "T1071",
                    "Application Layer Protocol",
                    "Correlated Network / Domain Communication"
            )
    );

    private static final MitreTechnique FALLBACK = new MitreTechnique(
            "Discovery",
            "T1082",
            "System Information Discovery",
            "Suspicious Correlated Activity Detected"
    );

    public MitreTechnique mapRule(String ruleCode) {
        if (ruleCode == null) {
            return FALLBACK;
        }
        return RULE_MAPPING.getOrDefault(ruleCode.toUpperCase(), FALLBACK);
    }

    public Map<String, MitreTechnique> getAllMappings() {
        return RULE_MAPPING;
    }
}
