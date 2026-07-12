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
 */
public record PlainFileKeyStoreConfiguration(
        Path custodyDirectory,
        boolean unencryptedPrivateKeysAcknowledged,
        PlaintextPrivateKeyCustodyConstraint plaintextPrivateKeyCustody) {
    public static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";

    public PlainFileKeyStoreConfiguration {
        Objects.requireNonNull(custodyDirectory, "custodyDirectory");
        Objects.requireNonNull(plaintextPrivateKeyCustody, "plaintextPrivateKeyCustody");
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
