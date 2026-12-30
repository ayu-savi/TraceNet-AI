package com.tracenet.service.parser;

import com.tracenet.domain.evidence.EvidenceFileType;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Component
public class ParserRegistry {

    private final Map<EvidenceFileType, EvidenceParser> parsers = new EnumMap<>(EvidenceFileType.class);

    public ParserRegistry(List<EvidenceParser> availableParsers) {
        for (EvidenceParser parser : availableParsers) {
            parsers.put(parser.supportedType(), parser);
        }
    }

    public EvidenceParser getParser(EvidenceFileType fileType) {
        EvidenceParser parser = parsers.get(fileType);
        if (parser == null) {
            throw new IllegalArgumentException("No parser registered for evidence file type: " + fileType);
        }
        return parser;
    }

    public boolean supports(EvidenceFileType fileType) {
        return parsers.containsKey(fileType);
    }
}
