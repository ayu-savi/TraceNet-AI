package com.tracenet.service;

import com.tracenet.domain.user.Role;
import com.tracenet.domain.user.User;
import com.tracenet.domain.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
@Profile({"dev", "local"})
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String devAdminPassword;

    public DataInitializer(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${tracenet.dev.admin-password:}") String devAdminPassword
    ) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.devAdminPassword = devAdminPassword;
    }

    @Override
    public void run(String... args) {
        if (userRepository.count() == 0) {
            if (StringUtils.hasText(devAdminPassword)) {
                if (devAdminPassword.trim().length() < 12) {
                    log.warn("Configured TRACENET_DEV_ADMIN_PASSWORD does not meet minimum length requirement (>= 12 chars). Skipping development admin provisioning.");
                    return;
                }
                log.info("Provisioning initial development administrator account: 'admin'...");
                User admin = new User(
                    "admin",
                    "admin@tracenet.local",
                    passwordEncoder.encode(devAdminPassword.trim()),
                    "Lead Forensic Investigator",
                    Role.ROLE_ADMIN
                );
                userRepository.save(admin);
                log.info("Initial development administrator 'admin' successfully provisioned.");
            } else {
                log.info("No TRACENET_DEV_ADMIN_PASSWORD configured. Skipping development administrator provisioning. Register an investigator via /api/v1/auth/register or set TRACENET_DEV_ADMIN_PASSWORD.");
            }
        }
    }
}
