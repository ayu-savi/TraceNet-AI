package com.tracenet.service.ai;

import com.tracenet.domain.ai.QuestionIntent;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class QuestionIntentClassifierTest {

    private final QuestionIntentClassifier classifier = new QuestionIntentClassifier();

    @Test
    void classifiesIntentsAndExtractsExactIndicatorsAndMitreIds() {
        var intel = classifier.classify("What does AbuseIPDB say about 1.2.3.4 and evil-host.org?");
        assertThat(intel.intent()).isEqualTo(QuestionIntent.EXTERNAL_INTEL);
        assertThat(intel.exactIndicators()).contains("1.2.3.4", "evil-host.org");

        var mitre = classifier.classify("Is T1110.001 supported by local evidence?");
        assertThat(mitre.intent()).isEqualTo(QuestionIntent.MITRE_CONTEXT);
        assertThat(mitre.mitreIds()).containsExactly("T1110.001");

        assertThat(classifier.classify("What should I investigate next?").intent())
                .isEqualTo(QuestionIntent.RECOMMENDATION);
        assertThat(classifier.classify("What evidence is missing or contradictory?").intent())
                .isEqualTo(QuestionIntent.MISSING_EVIDENCE);
        assertThat(classifier.classify("Which attack path steps are observed versus inferred?").intent())
                .isEqualTo(QuestionIntent.ATTACK_SEQUENCE);
        assertThat(classifier.classify("Give me possible hypotheses for this breach").intent())
                .isEqualTo(QuestionIntent.HYPOTHESIS);
        assertThat(classifier.classify("Summarize what happened in this case").intent())
                .isEqualTo(QuestionIntent.SUMMARY);
    }
}
