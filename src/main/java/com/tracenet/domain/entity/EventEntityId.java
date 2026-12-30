package com.tracenet.domain.entity;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

public class EventEntityId implements Serializable {

    private UUID eventId;
    private UUID entityId;
    private EventEntityRole roleInEvent;

    public EventEntityId() {}

    public EventEntityId(UUID eventId, UUID entityId, EventEntityRole roleInEvent) {
        this.eventId = eventId;
        this.entityId = entityId;
        this.roleInEvent = roleInEvent;
    }

    public UUID getEventId() { return eventId; }
    public UUID getEntityId() { return entityId; }
    public EventEntityRole getRoleInEvent() { return roleInEvent; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof EventEntityId that)) return false;
        return Objects.equals(eventId, that.eventId)
                && Objects.equals(entityId, that.entityId)
                && roleInEvent == that.roleInEvent;
    }

    @Override
    public int hashCode() {
        return Objects.hash(eventId, entityId, roleInEvent);
    }
}
