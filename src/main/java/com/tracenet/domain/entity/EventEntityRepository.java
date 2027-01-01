package com.tracenet.domain.entity;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Repository
public interface EventEntityRepository extends JpaRepository<EventEntity, EventEntityId> {

    List<EventEntity> findByEntityId(UUID entityId);

    List<EventEntity> findByEventId(UUID eventId);

    List<EventEntity> findByEventIdIn(Collection<UUID> eventIds);

    boolean existsByEventIdAndEntityIdAndRoleInEvent(UUID eventId, UUID entityId, EventEntityRole roleInEvent);
}
