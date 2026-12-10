package com.magrathea.bootstrap.staging;

import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.EncryptedSoftwareKeyStoreAdapter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

/** Selects encrypted software custody for the classical private CA qualification profile. */
@Configuration(proxyBeanMethods = false)
@Profile("private-pki-software")
class PrivatePkiSoftwareCustodyConfiguration {
    @Bean(destroyMethod = "close")
    EncryptedSoftwareKeyStoreAdapter encryptedSoftwareCustody(Environment environment) throws IOException {
        if (!"ecdsa-p256".equals(environment.getProperty("magrathea.staging.profile-set", "ecdsa-p256"))) {
            throw new IllegalStateException("Private PKI software custody requires the qualified EC P-256 profile");
        }
        var state = Path.of(environment.getRequiredProperty("magrathea.staging.state-directory"));
        if (Files.exists(state.resolve("custody"), LinkOption.NOFOLLOW_LINKS)
                || (Files.exists(state.resolve("pki-state.sqlite"), LinkOption.NOFOLLOW_LINKS)
                        && !Files.exists(state.resolve("kms-encrypted-custody.sqlite"), LinkOption.NOFOLLOW_LINKS))) {
            throw new IOException("Software custody needs a fresh volume or a complete software CA restore");
        }
        var profile = Path.of(environment.getRequiredProperty("magrathea.staging.profile-directory"))
                .resolve("kms/software-custody/aes-256-gcm-hkdf-sha256.yaml");
        try (var input = Files.newInputStream(profile)) {
            return EncryptedSoftwareKeyStoreAdapter.open(state,
                    Path.of(environment.getRequiredProperty("magrathea.software.wrapping-key-file")),
                    input.readNBytes(4097));
        }
    }
}
