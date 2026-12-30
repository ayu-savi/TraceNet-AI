package com.tracenet.service.storage;

public record ReconciliationReport(
        boolean dryRun,
        int stagingFilesPurged,
        int orphanFilesQuarantined,
        int missingPayloadsFlagged
) {
}
