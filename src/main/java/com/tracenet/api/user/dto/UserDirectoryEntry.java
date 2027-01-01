package com.tracenet.api.user.dto;

import com.tracenet.domain.user.Role;

import java.util.UUID;

public record UserDirectoryEntry(
        UUID id,
        String username,
        String fullName,
        Role role
) {}
