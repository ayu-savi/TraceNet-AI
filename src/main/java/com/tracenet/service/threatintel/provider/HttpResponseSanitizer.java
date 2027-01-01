package com.tracenet.service.threatintel.provider;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Normalizes, bounds, and sanitizes external threat intelligence provider responses
 * and error strings so credentials and oversized payloads are never stored or logged.
 */
public final class HttpResponseSanitizer {

    private static final Pattern MITRE_ID_PATTERN = Pattern.compile("\\b(T\\d{4}(?:\\.\\d{3})?)\\b", Pattern.CASE_INSENSITIVE);
    private static final int MAX_LIST_ITEMS = 25;
    private static final int MAX_STRING_LEN = 120;
    private static final int MAX_ERROR_LEN = 320;

    private HttpResponseSanitizer() {}

    public static String truncateBody(String body, int maxBytes) {
        if (body == null) return "";
        if (body.length() <= maxBytes) return body;
        throw new IllegalStateException("Provider response exceeded maximum allowed size (" + maxBytes + " bytes)");
    }

    public static String sanitizeError(String rawMessage, String apiKey) {
        if (!StringUtils.hasText(rawMessage)) {
            return "External provider request failed";
        }
        String sanitized = rawMessage;
        if (StringUtils.hasText(apiKey)) {
            sanitized = sanitized.replace(apiKey.trim(), "[REDACTED]");
        }
        sanitized = sanitized.replaceAll("(?i)(api[_-]?key|auth[_-]?key|key|token)=([^&\\s]+)", "$1=[REDACTED]");
        if (sanitized.length() > MAX_ERROR_LEN) {
            sanitized = sanitized.substring(0, MAX_ERROR_LEN) + "...";
        }
        return sanitized;
    }

    public static List<String> normalizeTags(Iterable<String> rawValues) {
        Set<String> cleaned = new LinkedHashSet<>();
        for (String val : rawValues) {
            if (!StringUtils.hasText(val)) continue;
            String trimmed = val.trim().toLowerCase(Locale.ROOT);
            if (trimmed.length() > MAX_STRING_LEN) {
                trimmed = trimmed.substring(0, MAX_STRING_LEN);
            }
            cleaned.add(trimmed);
            if (cleaned.size() >= MAX_LIST_ITEMS) break;
        }
        return new ArrayList<>(cleaned);
    }

    public static List<String> extractMitreTechniqueIds(Iterable<String> rawValues) {
        Set<String> ids = new LinkedHashSet<>();
        for (String raw : rawValues) {
            if (!StringUtils.hasText(raw)) continue;
            Matcher matcher = MITRE_ID_PATTERN.matcher(raw);
            while (matcher.find()) {
                ids.add(matcher.group(1).toUpperCase(Locale.ROOT));
                if (ids.size() >= MAX_LIST_ITEMS) {
                    return new ArrayList<>(ids);
                }
            }
        }
        return new ArrayList<>(ids);
    }
}
