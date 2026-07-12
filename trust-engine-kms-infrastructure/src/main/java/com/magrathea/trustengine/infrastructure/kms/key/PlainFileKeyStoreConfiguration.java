package com.magrathea.trustengine.infrastructure.kms.key;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Startup configuration for explicitly selected restricted plaintext key custody.
 *
 * @param custodyDirectory directory in which unencrypted PKCS#8 values would be stored
 * @param unencryptedPrivateKeysAcknowledged explicit operator acknowledgement of plaintext custody
 */
public record PlainFileKeyStoreConfiguration(
        Path custodyDirectory,
        boolean unencryptedPrivateKeysAcknowledged) {
    public static final String ACKNOWLEDGEMENT_CONFIGURATION_KEY =
            "magrathea.kms.plain-file.acknowledge-unencrypted-private-keys";

    public PlainFileKeyStoreConfiguration {
        Objects.requireNonNull(custodyDirectory, "custodyDirectory");
    }

    void validateForStartup() {
        if (!unencryptedPrivateKeysAcknowledged) {
            throw new PlaintextCustodyConfigurationFailure(
                    ACKNOWLEDGEMENT_CONFIGURATION_KEY,
                    "Restricted plaintext custody requires explicit acknowledgement via configuration key '"
                            + ACKNOWLEDGEMENT_CONFIGURATION_KEY + "'");
        }
    }
}
