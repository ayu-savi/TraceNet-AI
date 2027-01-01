package com.tracenet.service.ai;

import com.tracenet.domain.ai.QuestionIntent;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic question intent classifier and query token extractor used by hybrid
 * structured + keyword retrieval without invoking an LLM round-trip.
 */
@Component
public class QuestionIntentClassifier {

    private static final Pattern IPV4_PATTERN = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
    private static final Pattern MITRE_PATTERN = Pattern.compile("\\b(T\\d{4}(?:\\.\\d{3})?)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern HASH_PATTERN = Pattern.compile("\\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\\b");
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("\\b([a-zA-Z0-9-]+\\.[a-zA-Z]{2,}(?:\\.[a-zA-Z]{2,})?)\\b");

    private static final Set<String> STOP_WORDS = Set.of(
            "what", "which", "when", "where", "who", "whom", "whose", "why", "how",
            "this", "that", "these", "those", "from", "with", "about", "into", "over",
            "under", "between", "does", "have", "been", "were", "will", "would", "could",
            "should", "there", "their", "they", "them", "case", "investigation", "show",
            "tell", "give", "list", "find", "please", "explain", "check", "look"
    );

    public record ClassifiedQuery(
            QuestionIntent intent,
            Set<String> exactIndicators,
            Set<String> mitreIds,
            Set<String> keywords
    ) {}

    public ClassifiedQuery classify(String question) {
        if (question == null || question.isBlank()) {
            return new ClassifiedQuery(QuestionIntent.GENERAL, Set.of(), Set.of(), Set.of());
        }
        String lower = question.toLowerCase(Locale.ROOT);

        Set<String> indicators = new LinkedHashSet<>();
        extractMatches(IPV4_PATTERN, question, indicators, false);
        extractMatches(HASH_PATTERN, question, indicators, true);
        extractMatches(DOMAIN_PATTERN, question, indicators, true);

        Set<String> mitreIds = new LinkedHashSet<>();
        Matcher mitreMatcher = MITRE_PATTERN.matcher(question);
        while (mitreMatcher.find()) {
            mitreIds.add(mitreMatcher.group(1).toUpperCase(Locale.ROOT));
        }

        Set<String> keywords = new LinkedHashSet<>();
        for (String token : lower.split("[^a-z0-9._\\-]+")) {
            if (token.length() >= 3 && !STOP_WORDS.contains(token)) {
                keywords.add(token);
                if (keywords.size() >= 15) break;
            }
        }

        QuestionIntent intent;
        if (containsAny(lower, "next step", "recommend", "investigate next", "should i do", "what should")) {
            intent = QuestionIntent.RECOMMENDATION;
        } else if (containsAny(lower, "missing", "gap", "contradict", "unknown", "incomplete", "uncertain")) {
            intent = QuestionIntent.MISSING_EVIDENCE;
        } else if (containsAny(lower, "hypothesis", "hypotheses", "theory", "possible explanation", "could this be")) {
            intent = QuestionIntent.HYPOTHESIS;
        } else if (!mitreIds.isEmpty() || containsAny(lower, "mitre", "att&ck", "attack technique", "tactic")) {
            intent = QuestionIntent.MITRE_CONTEXT;
        } else if (containsAny(lower, "sequence", "timeline", "attack path", "narrative", "unfold", "reconstruct", "pivot", "observed versus inferred", "observed vs inferred")) {
            intent = QuestionIntent.ATTACK_SEQUENCE;
        } else if (containsAny(lower, "reputation", "abuseipdb", "virustotal", "otx", "urlhaus", "threat intel", "external intel", "ioc", "indicator", "malware family")) {
            intent = QuestionIntent.EXTERNAL_INTEL;
        } else if (containsAny(lower, "summary", "summarize", "what happened", "overview", "brief", "executive")) {
            intent = QuestionIntent.SUMMARY;
        } else if (containsAny(lower, "which evidence", "direct evidence", "observed", "raw log", "proof", "support this")) {
            intent = QuestionIntent.FACTS_OBSERVED;
        } else {
            intent = QuestionIntent.GENERAL;
        }

        return new ClassifiedQuery(intent, indicators, mitreIds, keywords);
    }

    private void extractMatches(Pattern pattern, String input, Set<String> out, boolean lowercase) {
        Matcher m = pattern.matcher(input);
        while (m.find()) {
            String val = m.group(1);
            out.add(lowercase ? val.toLowerCase(Locale.ROOT) : val);
        }
    }

    private boolean containsAny(String haystack, String... needles) {
        for (String needle : needles) {
            if (haystack.contains(needle)) return true;
        }
        return false;
    }
}
