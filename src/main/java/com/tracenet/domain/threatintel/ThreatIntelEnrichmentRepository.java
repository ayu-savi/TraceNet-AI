package com.tracenet.domain.threatintel;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface ThreatIntelEnrichmentRepository extends JpaRepository<ThreatIntelEnrichment, UUID> {

    List<ThreatIntelEnrichment> findByInvestigationId(UUID investigationId);

    List<ThreatIntelEnrichment> findByIndicatorIdOrderByRetrievedAtDesc(UUID indicatorId);

    List<ThreatIntelEnrichment> findByIndicatorIdIn(Collection<UUID> indicatorIds);

    Optional<ThreatIntelEnrichment> findByIndicatorIdAndProviderName(UUID indicatorId, String providerName);
}
