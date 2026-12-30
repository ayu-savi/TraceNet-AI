package com.tracenet.service.storage;

import java.nio.file.Path;

public record StoredEvidence(
        Path finalPath,
        String relativeCasPath,
        String sha256Hash,
        long sizeBytes,
        boolean duplicate
) {
}
