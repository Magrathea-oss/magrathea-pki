package com.magrathea.trustengine.infrastructure.kms.lifecycle.generation;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.custody.PlaintextCustodyConfigurationFailure;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Startup configuration for explicitly selected restricted plaintext key custody.
 *
 * @param custodyDirectory directory in which acknowledged unencrypted PKCS#8 or raw AES-256
 *        values would be stored
 * @param unencryptedPrivateKeysAcknowledged explicit operator acknowledgement of plaintext private-key custody
 * @param unencryptedPrivateAndSecretKeysAcknowledged separate explicit acknowledgement of plaintext
 *        private-and-secret-material custody; the private-key-only acknowledgement never implies it
 * @param plaintextPrivateKeyCustody trusted active constraint governing plaintext private-key custody
 * @param expectedFilesystemOwner configured operating-system principal expected to own custody artifacts
 */
public record PlainFileKeyStoreConfiguration(
        Path custodyDirectory,
        boolean unencryptedPrivateKeysAcknowledged,
        boolean unencryptedPrivateAndSecretKeysAcknowledged,
        PlaintextPrivateKeyCustodyConstraint plaintextPrivateKeyCustody,
        String expectedFilesystemOwner) {
    public static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";
    public static final String PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-and-secret-keys";

    /** Backward-compatible EC-only configuration; it never consents to raw secret-key custody. */
    public PlainFileKeyStoreConfiguration(
            Path custodyDirectory,
            boolean unencryptedPrivateKeysAcknowledged,
            PlaintextPrivateKeyCustodyConstraint plaintextPrivateKeyCustody,
            String expectedFilesystemOwner) {
        this(
                custodyDirectory,
                unencryptedPrivateKeysAcknowledged,
                false,
                plaintextPrivateKeyCustody,
                expectedFilesystemOwner);
    }

    public PlainFileKeyStoreConfiguration {
        Objects.requireNonNull(custodyDirectory, "custodyDirectory");
        Objects.requireNonNull(plaintextPrivateKeyCustody, "plaintextPrivateKeyCustody");
        Objects.requireNonNull(expectedFilesystemOwner, "expectedFilesystemOwner");
        if (expectedFilesystemOwner.isBlank()) {
            throw new IllegalArgumentException("expectedFilesystemOwner must not be blank");
        }
    }

    public void validateForStartup() {
        if (!unencryptedPrivateKeysAcknowledged) {
            throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                    ACKNOWLEDGEMENT_CONFIGURATION_KEY);
        }
        if (plaintextPrivateKeyCustody == PlaintextPrivateKeyCustodyConstraint.PROHIBITED) {
            throw PlaintextCustodyConfigurationFailure.prohibitedBy(plaintextPrivateKeyCustody);
        }
    }

    void requireRawSecretMaterialAcknowledgement() {
        if (!unencryptedPrivateAndSecretKeysAcknowledged) {
            throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                    PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY);
        }
    }
}
