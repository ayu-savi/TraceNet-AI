package com.tracenet.domain.investigation;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
    name = "investigation_members",
    uniqueConstraints = {
        @UniqueConstraint(name = "idx_inv_members_unique", columnNames = {"investigation_id", "user_id"})
    }
)
public class InvestigationMember {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "investigation_id", nullable = false)
    private UUID investigationId;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Enumerated(EnumType.STRING)
    @Column(name = "role_in_case", nullable = false, length = 30)
    private InvestigationMemberRole roleInCase = InvestigationMemberRole.INVESTIGATOR;

    @Column(name = "added_by_id")
    private UUID addedById;

    @Column(name = "assigned_at", nullable = false, updatable = false)
    private Instant assignedAt = Instant.now();

    public InvestigationMember() {}

    public InvestigationMember(
            UUID investigationId,
            UUID userId,
            InvestigationMemberRole roleInCase,
            UUID addedById
    ) {
        this.investigationId = investigationId;
        this.userId = userId;
        this.roleInCase = roleInCase != null ? roleInCase : InvestigationMemberRole.INVESTIGATOR;
        this.addedById = addedById;
        this.assignedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }

    public UUID getInvestigationId() { return investigationId; }
    public void setInvestigationId(UUID investigationId) { this.investigationId = investigationId; }

    public UUID getUserId() { return userId; }
    public void setUserId(UUID userId) { this.userId = userId; }

    public InvestigationMemberRole getRoleInCase() { return roleInCase; }
    public void setRoleInCase(InvestigationMemberRole roleInCase) { this.roleInCase = roleInCase; }

    public UUID getAddedById() { return addedById; }
    public void setAddedById(UUID addedById) { this.addedById = addedById; }

    public Instant getAssignedAt() { return assignedAt; }
    public void setAssignedAt(Instant assignedAt) { this.assignedAt = assignedAt; }
}
