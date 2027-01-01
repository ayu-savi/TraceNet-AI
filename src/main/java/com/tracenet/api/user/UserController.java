package com.tracenet.api.user;

import com.tracenet.api.common.ApiResponse;
import com.tracenet.api.user.dto.UserDirectoryEntry;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Comparator;
import java.util.List;
import java.util.Locale;

@RestController
@RequestMapping("/api/v1/users")
public class UserController {

    private final UserRepository userRepository;

    public UserController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<List<UserDirectoryEntry>>> listActiveUsers(
            @RequestParam(required = false) String search
    ) {
        String query = StringUtils.hasText(search) ? search.trim().toLowerCase(Locale.ROOT) : null;
        List<UserDirectoryEntry> users = userRepository.findAll().stream()
                .filter(User::isActive)
                .filter(user -> query == null
                        || user.getUsername().toLowerCase(Locale.ROOT).contains(query)
                        || user.getFullName().toLowerCase(Locale.ROOT).contains(query))
                .sorted(Comparator.comparing(User::getFullName, String.CASE_INSENSITIVE_ORDER))
                .limit(50)
                .map(u -> new UserDirectoryEntry(u.getId(), u.getUsername(), u.getFullName(), u.getRole()))
                .toList();
        return ResponseEntity.ok(ApiResponse.ok(users));
    }
}
