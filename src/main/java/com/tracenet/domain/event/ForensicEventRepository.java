package com.tracenet.domain.event;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Repository
public interface ForensicEventRepository extends JpaRepository<ForensicEvent, UUID>, JpaSpecificationExecutor<ForensicEvent> {

    List<ForensicEvent> findByInvestigationIdOrderByTimestampUtcAsc(UUID investigationId);

    Page<ForensicEvent> findByInvestigationIdOrderByTimestampUtcDesc(UUID investigationId, Pageable pageable);

    Page<ForensicEvent> findByInvestigationIdAndCategoryOrderByTimestampUtcDesc(
            UUID investigationId,
            EventCategory category,
            Pageable pageable
    );

    Optional<ForensicEvent> findByEventFingerprint(String eventFingerprint);

    Optional<ForensicEvent> findByIdAndInvestigationId(UUID id, UUID investigationId);

    boolean existsByEventFingerprint(String eventFingerprint);

    @Query("SELECT e.eventFingerprint FROM ForensicEvent e WHERE e.eventFingerprint IN :fingerprints")
    Set<String> findExistingFingerprints(@Param("fingerprints") Collection<String> fingerprints);

    long countByInvestigationId(UUID investigationId);

    long countByEvidenceId(UUID evidenceId);

    long countByInvestigationIdIn(Collection<UUID> investigationIds);

    @Query("SELECT e.investigationId, COUNT(e) FROM ForensicEvent e WHERE e.investigationId IN :ids GROUP BY e.investigationId")
    List<Object[]> countGroupedByInvestigation(@Param("ids") Collection<UUID> ids);
}
