package com.tracenet.domain.relationship;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

@Repository
public interface EventObservationGroupRepository extends JpaRepository<EventObservationGroup, UUID> {

    List<EventObservationGroup> findByInvestigationId(UUID investigationId);

    List<EventObservationGroup> findByGroupId(UUID groupId);

    List<EventObservationGroup> findByCanonicalEventId(UUID canonicalEventId);

    boolean existsByGroupIdAndObservationEventId(UUID groupId, UUID observationEventId);
}
