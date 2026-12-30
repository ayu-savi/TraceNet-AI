package com.tracenet.service.analysis;

import com.tracenet.domain.entity.EntityType;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.util.Locale;

@Component
public class EntityNormalizer {

    public String normalize(EntityType type, String rawValue) {
        if (rawValue == null) {
            return null;
        }
        String value = defang(rawValue.trim());
        value = stripOuterPunctuation(value);
        if (value.isEmpty()) {
            return null;
        }

        return switch (type) {
            case IP_ADDRESS -> normalizeIp(value);
            case DOMAIN, HOSTNAME -> normalizeDomainOrHost(value);
            case EMAIL_ADDRESS -> value.toLowerCase(Locale.ROOT);
            case USER_ACCOUNT -> value.toLowerCase(Locale.ROOT);
            case FILE_HASH -> normalizeHash(value);
            case URL -> normalizeUrl(value);
        };
    }

    public String defang(String input) {
        return input
                .replace("[.]", ".")
                .replace("(.)", ".")
                .replace("[:]", ":")
                .replace("hxxps://", "https://")
                .replace("hxxp://", "http://");
    }

    private String stripOuterPunctuation(String input) {
        String s = input;
        while (!s.isEmpty() && isOuterDelimiter(s.charAt(0))) {
            s = s.substring(1);
        }
        while (!s.isEmpty() && isOuterDelimiter(s.charAt(s.length() - 1))) {
            s = s.substring(0, s.length() - 1);
        }
        return s.trim();
    }

    private boolean isOuterDelimiter(char c) {
        return c == '"' || c == '\'' || c == '<' || c == '>' || c == ',' || c == ';' || c == ')' || c == '(';
    }

    private String normalizeIp(String raw) {
        String candidate = raw;
        if (candidate.startsWith("[") && candidate.endsWith("]")) {
            candidate = candidate.substring(1, candidate.length() - 1);
        }
        if (candidate.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) {
            String[] octets = candidate.split("\\.");
            StringBuilder canonical = new StringBuilder();
            for (int i = 0; i < octets.length; i++) {
                int part;
                try {
                    part = Integer.parseInt(octets[i]);
                } catch (NumberFormatException ex) {
                    return null;
                }
                if (part < 0 || part > 255) {
                    return null;
                }
                if (i > 0) canonical.append('.');
                canonical.append(part);
            }
            return canonical.toString();
        }
        if (candidate.contains(":")) {
            try {
                InetAddress addr = InetAddress.getByName(candidate);
                return addr.getHostAddress().toLowerCase(Locale.ROOT);
            } catch (Exception ex) {
                return null;
            }
        }
        return null;
    }

    private String normalizeDomainOrHost(String raw) {
        String lower = raw.toLowerCase(Locale.ROOT);
        while (lower.endsWith(".")) {
            lower = lower.substring(0, lower.length() - 1);
        }
        return lower.isEmpty() ? null : lower;
    }

    private String normalizeHash(String raw) {
        String lower = raw.toLowerCase(Locale.ROOT);
        if (lower.matches("^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$")) {
            return lower;
        }
        return null;
    }

    private String normalizeUrl(String raw) {
        try {
            URI uri = URI.create(raw);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "http";
            String host = uri.getHost() != null ? uri.getHost().toLowerCase(Locale.ROOT) : null;
            if (host == null) {
                return raw.toLowerCase(Locale.ROOT);
            }
            int port = uri.getPort();
            String path = uri.getRawPath() != null ? uri.getRawPath() : "";
            if (path.endsWith("/") && path.length() > 1) {
                path = path.substring(0, path.length() - 1);
            }
            String query = uri.getRawQuery() != null ? "?" + uri.getRawQuery() : "";
            String portPart = port > 0 ? ":" + port : "";
            return scheme + "://" + host + portPart + path + query;
        } catch (IllegalArgumentException ex) {
            return raw.toLowerCase(Locale.ROOT);
        }
    }
}
