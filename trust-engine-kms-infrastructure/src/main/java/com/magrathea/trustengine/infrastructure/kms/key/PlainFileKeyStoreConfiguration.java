package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Startup configuration for explicitly selected restricted plaintext key custody.
 *
 * @param custodyDirectory directory in which unencrypted PKCS#8 values would be stored
 * @param unencryptedPrivateKeysAcknowledged explicit operator acknowledgement of plaintext custody
 * @param plaintextPrivateKeyCustody trusted active constraint governing plaintext private-key custody
 * @param expectedFilesystemOwner configured operating-system principal expected to own custody artifacts
 */
public record PlainFileKeyStoreConfiguration(
        Path custodyDirectory,
        boolean unencryptedPrivateKeysAcknowledged,
        PlaintextPrivateKeyCustodyConstraint plaintextPrivateKeyCustody,
        String expectedFilesystemOwner) {
    public static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";

    public PlainFileKeyStoreConfiguration {
        Objects.requireNonNull(custodyDirectory, "custodyDirectory");
        Objects.requireNonNull(plaintextPrivateKeyCustody, "plaintextPrivateKeyCustody");
        Objects.requireNonNull(expectedFilesystemOwner, "expectedFilesystemOwner");
        if (expectedFilesystemOwner.isBlank()) {
            throw new IllegalArgumentException("expectedFilesystemOwner must not be blank");
        }
    }

    void validateForStartup() {
        if (!unencryptedPrivateKeysAcknowledged) {
            throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                    ACKNOWLEDGEMENT_CONFIGURATION_KEY);
        }
        if (plaintextPrivateKeyCustody == PlaintextPrivateKeyCustodyConstraint.PROHIBITED) {
            throw PlaintextCustodyConfigurationFailure.prohibitedBy(plaintextPrivateKeyCustody);
        }
    }
}
