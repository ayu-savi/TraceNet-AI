package com.tracenet.domain.investigation;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface InvestigationMemberRepository extends JpaRepository<InvestigationMember, UUID> {

    List<InvestigationMember> findByInvestigationIdOrderByAssignedAtAsc(UUID investigationId);

    List<InvestigationMember> findByUserId(UUID userId);

    Optional<InvestigationMember> findByInvestigationIdAndUserId(UUID investigationId, UUID userId);

    boolean existsByInvestigationIdAndUserId(UUID investigationId, UUID userId);

    boolean existsByInvestigationIdAndUserIdAndRoleInCase(
            UUID investigationId,
            UUID userId,
            InvestigationMemberRole roleInCase
    );

    void deleteByInvestigationIdAndUserId(UUID investigationId, UUID userId);
}
