package com.tracenet.service.parser;

import java.util.UUID;

public record ParseContext(
        UUID investigationId,
        UUID evidenceId,
        String evidenceSha256
) {
}
