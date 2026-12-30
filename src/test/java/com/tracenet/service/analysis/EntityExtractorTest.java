package com.tracenet.service.analysis;

import com.tracenet.domain.entity.EntityType;
import com.tracenet.domain.entity.EventEntityRole;
import com.tracenet.domain.event.EventCategory;
import com.tracenet.domain.event.ForensicEvent;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class EntityExtractorTest {

    private EntityNormalizer normalizer;
    private EntityExtractor extractor;

    @BeforeEach
    void setUp() {
        normalizer = new EntityNormalizer();
        extractor = new EntityExtractor(normalizer);
    }

    @Test
    @DisplayName("EntityNormalizer should canonicalize and defang indicators")
    void shouldCanonicalizeIndicators() {
        assertThat(normalizer.normalize(EntityType.DOMAIN, "Example[.]COM.")).isEqualTo("example.com");
        assertThat(normalizer.normalize(EntityType.EMAIL_ADDRESS, "  Admin@Agency.GOV ")).isEqualTo("admin@agency.gov");
        assertThat(normalizer.normalize(EntityType.USER_ACCOUNT, "ALICE")).isEqualTo("alice");
        assertThat(normalizer.normalize(EntityType.IP_ADDRESS, "192.168.01.05")).isEqualTo("192.168.1.5");
        assertThat(normalizer.normalize(EntityType.IP_ADDRESS, "2001:0DB8::0001")).isEqualTo("2001:db8:0:0:0:0:0:1");
        assertThat(normalizer.normalize(EntityType.IP_ADDRESS, "999.1.1.1")).isNull();
        assertThat(normalizer.normalize(EntityType.URL, "hxxps://Evil[.]COM/path/?a=1")).isEqualTo("https://evil.com/path?a=1");
        assertThat(normalizer.normalize(EntityType.FILE_HASH, "A".repeat(64))).isEqualTo("a".repeat(64));
        assertThat(normalizer.normalize(EntityType.FILE_HASH, "badhash")).isNull();
    }

    @Test
    @DisplayName("EntityExtractor should extract structured fields and regex IOCs with proper roles")
    void shouldExtractStructuredAndRegexEntities() {
        String sha256 = "0123456789abcdef".repeat(4);
        ForensicEvent event = new ForensicEvent();
        event.setCategory(EventCategory.AUTHENTICATION);
        event.setSourceIp("203.0.113.5");
        event.setDestinationIp("10.0.0.9");
        event.setUsername("Admin");
        event.setHostname("BASTION-01");
        event.setDomain("C2.EXAMPLE.COM.");
        event.setRawPayload("Alert from 203.0.113.5 touching 198.51.100.77 mail=soc@agency.gov "
                + "url=https://drop.example.org/payload.bin sha256=" + sha256.toUpperCase());

        List<EntityExtractor.ExtractedEntity> extracted = extractor.extract(event);

        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.IP_ADDRESS
                && e.normalizedValue().equals("203.0.113.5") && e.role() == EventEntityRole.SOURCE);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.IP_ADDRESS
                && e.normalizedValue().equals("10.0.0.9") && e.role() == EventEntityRole.DESTINATION);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.USER_ACCOUNT
                && e.normalizedValue().equals("admin") && e.role() == EventEntityRole.ACTOR);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.HOSTNAME
                && e.normalizedValue().equals("bastion-01") && e.role() == EventEntityRole.TARGET);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.DOMAIN
                && e.normalizedValue().equals("c2.example.com") && e.role() == EventEntityRole.DESTINATION);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.IP_ADDRESS
                && e.normalizedValue().equals("198.51.100.77") && e.role() == EventEntityRole.MENTIONED);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.EMAIL_ADDRESS
                && e.normalizedValue().equals("soc@agency.gov") && e.role() == EventEntityRole.MENTIONED);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.URL
                && e.normalizedValue().equals("https://drop.example.org/payload.bin") && e.role() == EventEntityRole.MENTIONED);
        assertThat(extracted).anyMatch(e -> e.entityType() == EntityType.FILE_HASH
                && e.normalizedValue().equals(sha256) && e.role() == EventEntityRole.SUBJECT);

        // Structured source IP should NOT be duplicated as MENTIONED
        long srcIpCount = extracted.stream()
                .filter(e -> e.entityType() == EntityType.IP_ADDRESS && e.normalizedValue().equals("203.0.113.5"))
                .count();
        assertThat(srcIpCount).isEqualTo(1);
    }
}
