package com.tracenet.service.parser;

import com.tracenet.domain.evidence.EvidenceFileType;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

public interface EvidenceParser {

    long MALFORMED_THRESHOLD_SAMPLE = 1_000L;
    double MALFORMED_MAX_RATIO = 0.50;

    String parserName();

    String parserVersion();

    EvidenceFileType supportedType();

    Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber);

    /**
     * Bounded-memory single-pass streaming parser. Emits records directly to {@code consumer}
     * without retaining the full file in heap memory. Aborts when more than 50% of the first
     * 1,000 non-blank records fail parsing to prevent ingesting corrupt or mismatched data.
     */
    default ParseStats parseStreaming(
            ParseContext context,
            InputStream inputStream,
            Consumer<ParsedEventRecord> consumer
    ) throws IOException {
        long nonBlank = 0;
        long parsed = 0;
        long failed = 0;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(inputStream, StandardCharsets.UTF_8), 32 * 1024)) {
            String line;
            long lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.isBlank()) {
                    continue;
                }
                nonBlank++;
                Optional<ParsedEventRecord> record = parseLine(context, line, lineNumber);
                if (record.isPresent()) {
                    parsed++;
                    consumer.accept(record.get());
                } else {
                    failed++;
                }
                if (nonBlank == MALFORMED_THRESHOLD_SAMPLE && failed > nonBlank * MALFORMED_MAX_RATIO) {
                    throw new IllegalArgumentException(
                            "Malformed record threshold exceeded for " + parserName()
                                    + ": " + failed + "/" + nonBlank + " initial lines failed parsing"
                    );
                }
            }
        }
        return new ParseStats(nonBlank, parsed, failed, 0);
    }

    default List<ParsedEventRecord> parseStream(ParseContext context, InputStream inputStream) throws IOException {
        List<ParsedEventRecord> events = new ArrayList<>();
        parseStreaming(context, inputStream, events::add);
        return events;
    }
}
