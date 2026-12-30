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

public interface EvidenceParser {

    String parserName();

    String parserVersion();

    EvidenceFileType supportedType();

    Optional<ParsedEventRecord> parseLine(ParseContext context, String rawLine, long lineNumber);

    default List<ParsedEventRecord> parseStream(ParseContext context, InputStream inputStream) throws IOException {
        List<ParsedEventRecord> events = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            String line;
            long lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                if (line.isBlank()) {
                    continue;
                }
                parseLine(context, line, lineNumber).ifPresent(events::add);
            }
        }
        return events;
    }
}
