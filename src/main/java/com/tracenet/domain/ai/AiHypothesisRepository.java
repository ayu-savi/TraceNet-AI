package com.tracenet.domain.ai;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface AiHypothesisRepository extends JpaRepository<AiHypothesis, UUID> {

    List<AiHypothesis> findByInvestigationIdOrderByCreatedAtDesc(UUID investigationId);

    Optional<AiHypothesis> findByIdAndInvestigationId(UUID id, UUID investigationId);

    Optional<AiHypothesis> findByInvestigationIdAndTitleIgnoreCase(UUID investigationId, String title);
}
