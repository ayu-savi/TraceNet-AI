package com.tracenet.domain.ai;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface AiConversationRepository extends JpaRepository<AiConversation, UUID> {

    List<AiConversation> findByInvestigationIdOrderByUpdatedAtDesc(UUID investigationId);

    Optional<AiConversation> findByIdAndInvestigationId(UUID id, UUID investigationId);
}
