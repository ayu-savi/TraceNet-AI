package com.tracenet.domain.entity;

import jakarta.persistence.*;

import java.util.UUID;

@Entity
@Table(name = "event_entities")
@IdClass(EventEntityId.class)
public class EventEntity {

    @Id
    @Column(name = "event_id", nullable = false)
    private UUID eventId;

    @Id
    @Column(name = "entity_id", nullable = false)
    private UUID entityId;

    @Id
    @Enumerated(EnumType.STRING)
    @Column(name = "role_in_event", nullable = false, length = 50)
    private EventEntityRole roleInEvent;

    public EventEntity() {}

    public EventEntity(UUID eventId, UUID entityId, EventEntityRole roleInEvent) {
        this.eventId = eventId;
        this.entityId = entityId;
        this.roleInEvent = roleInEvent;
    }

    public UUID getEventId() { return eventId; }
    public void setEventId(UUID eventId) { this.eventId = eventId; }

    public UUID getEntityId() { return entityId; }
    public void setEntityId(UUID entityId) { this.entityId = entityId; }

    public EventEntityRole getRoleInEvent() { return roleInEvent; }
    public void setRoleInEvent(EventEntityRole roleInEvent) { this.roleInEvent = roleInEvent; }
}
