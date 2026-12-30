package com.tracenet.service.parser;

import com.tracenet.domain.event.EventRecordLocatorType;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;

public final class EventFingerprintUtil {

    private EventFingerprintUtil() {}

    /**
     * Computes deterministic event identity per repository architectural tenet #6:
     * SHA-256(investigation_id || evidence_sha256 || raw_record_locator_type || raw_record_locator_value || parser_name || parser_version)
     */
    public static String compute(
            UUID investigationId,
            String evidenceSha256,
            EventRecordLocatorType locatorType,
            long locatorValue,
            String parserName,
            String parserVersion
    ) {
        String canonical = String.join("|",
                String.valueOf(investigationId),
                evidenceSha256 != null ? evidenceSha256.toLowerCase() : "",
                locatorType != null ? locatorType.name() : EventRecordLocatorType.LINE_NUMBER.name(),
                String.valueOf(locatorValue),
                parserName != null ? parserName : "",
                parserVersion != null ? parserVersion : ""
        );
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", ex);
        }
    }
}
