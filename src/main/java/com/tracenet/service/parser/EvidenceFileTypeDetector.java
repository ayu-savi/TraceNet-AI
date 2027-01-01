package com.tracenet.service.parser;

import com.tracenet.domain.evidence.EvidenceFileType;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Locale;
import java.util.regex.Pattern;

@Component
public class EvidenceFileTypeDetector {

    private static final int SAMPLE_BYTES = 4096;
    private static final Pattern SYSLOG_PREFIX = Pattern.compile("^<\\d{1,3}>\\d+\\s+\\S+");
    private static final Pattern BSD_AUTH_PREFIX = Pattern.compile("^[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+\\S+");

    public void validateTextEvidence(Path casPath) throws IOException {
        byte[] sample = readSample(casPath);
        validateNotDisallowedBinary(sample);
    }

    public EvidenceFileType detect(Path casPath, String fileName, String contentType) throws IOException {
        byte[] sample = readSample(casPath);
        validateNotDisallowedBinary(sample);

        String snippet = new String(sample, StandardCharsets.UTF_8).stripLeading();
        String firstLine = extractFirstNonBlankLine(snippet);
        if (firstLine != null) {
            if (firstLine.startsWith("{") && firstLine.contains(":")) {
                return EvidenceFileType.JSON;
            }
            if (SYSLOG_PREFIX.matcher(firstLine).find()) {
                return EvidenceFileType.SYSLOG;
            }
            if (BSD_AUTH_PREFIX.matcher(firstLine).find()) {
                return EvidenceFileType.AUTH_LOG;
            }
            String lowerFirst = firstLine.toLowerCase(Locale.ROOT);
            if (firstLine.contains(",")
                    && (lowerFirst.contains("timestamp") || lowerFirst.contains("source_ip")
                    || lowerFirst.contains("event_type") || lowerFirst.contains("src_ip"))) {
                return EvidenceFileType.CSV;
            }
        }

        return detectByMetadata(fileName, contentType);
    }

    public EvidenceFileType detectByMetadata(String fileName, String contentType) {
        String lower = fileName != null ? fileName.toLowerCase(Locale.ROOT) : "";
        if (lower.endsWith(".csv")) {
            return EvidenceFileType.CSV;
        }
        if (lower.endsWith(".json") || lower.endsWith(".ndjson") || lower.endsWith(".jsonl")) {
            return EvidenceFileType.JSON;
        }
        if (lower.contains("syslog") || lower.endsWith(".syslog")) {
            return EvidenceFileType.SYSLOG;
        }
        if (lower.contains("auth") || lower.contains("secure")) {
            return EvidenceFileType.AUTH_LOG;
        }
        if (contentType != null) {
            String ct = contentType.toLowerCase(Locale.ROOT);
            if (ct.contains("json")) {
                return EvidenceFileType.JSON;
            }
            if (ct.contains("csv")) {
                return EvidenceFileType.CSV;
            }
        }
        return EvidenceFileType.AUTH_LOG;
    }

    private byte[] readSample(Path casPath) throws IOException {
        try (InputStream is = Files.newInputStream(casPath, LinkOption.NOFOLLOW_LINKS)) {
            return is.readNBytes(SAMPLE_BYTES);
        }
    }

    private void validateNotDisallowedBinary(byte[] sample) {
        if (sample.length == 0) {
            throw new IllegalArgumentException("Evidence file contains no readable bytes");
        }
        if (sample.length >= 2 && sample[0] == 'M' && sample[1] == 'Z') {
            throw new IllegalArgumentException("Rejected executable (PE/MZ) binary payload uploaded as log evidence");
        }
        if (sample.length >= 4 && sample[0] == 0x7F && sample[1] == 'E' && sample[2] == 'L' && sample[3] == 'F') {
            throw new IllegalArgumentException("Rejected executable (ELF) binary payload uploaded as log evidence");
        }
        if (sample.length >= 4 && sample[0] == '%' && sample[1] == 'P' && sample[2] == 'D' && sample[3] == 'F') {
            throw new IllegalArgumentException("Rejected PDF binary payload uploaded as structured text log evidence");
        }
        if (sample.length >= 4 && sample[0] == 'P' && sample[1] == 'K' && sample[2] == 0x03 && sample[3] == 0x04) {
            throw new IllegalArgumentException("Rejected compressed archive (ZIP) payload uploaded as text log evidence");
        }
        for (byte b : sample) {
            if (b == 0) {
                throw new IllegalArgumentException("Rejected binary payload containing NUL bytes; expected UTF-8 text log");
            }
        }
    }

    private String extractFirstNonBlankLine(String snippet) {
        int start = 0;
        while (start < snippet.length()) {
            int nl = snippet.indexOf('\n', start);
            String line = (nl >= 0 ? snippet.substring(start, nl) : snippet.substring(start)).trim();
            if (!line.isEmpty()) {
                return line;
            }
            if (nl < 0) {
                break;
            }
            start = nl + 1;
        }
        return null;
    }
}
