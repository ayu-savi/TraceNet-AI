package com.tracenet.domain.investigation;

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
import java.util.UUID;

@Repository
public interface InvestigationRepository extends JpaRepository<Investigation, UUID>, JpaSpecificationExecutor<Investigation> {

    Optional<Investigation> findByReferenceCode(String referenceCode);

    boolean existsByReferenceCode(String referenceCode);

    Optional<Investigation> findTopByReferenceCodeStartingWithOrderByReferenceCodeDesc(String prefix);

    long countByStatus(InvestigationStatus status);

    long countByStatusIn(Collection<InvestigationStatus> statuses);

    List<Investigation> findByLeadInvestigatorIdOrderByCreatedAtDesc(UUID leadInvestigatorId);

    @Query("""
        SELECT i FROM Investigation i
        WHERE i.leadInvestigatorId = :userId
           OR EXISTS (
               SELECT 1 FROM InvestigationMember m
               WHERE m.investigationId = i.id AND m.userId = :userId
           )
        ORDER BY i.updatedAt DESC
        """)
    Page<Investigation> findAccessibleByUserId(@Param("userId") UUID userId, Pageable pageable);
}
