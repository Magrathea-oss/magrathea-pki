package com.magrathea.trustengine.infrastructure.kms.custody;

import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;

/** Typed startup refusal caused by unsafe restricted plaintext custody configuration or policy. */
public final class PlaintextCustodyConfigurationFailure extends RuntimeException {
    public enum Reason {
        ACKNOWLEDGEMENT_REQUIRED,
        PLAINTEXT_PRIVATE_KEY_CUSTODY_PROHIBITED,
        UNSUPPORTED_FILESYSTEM
    }

    private final Reason reason;
    private final String configurationKey;
    private final PlaintextPrivateKeyCustodyConstraint custodyConstraint;

    private PlaintextCustodyConfigurationFailure(
            Reason reason,
            String configurationKey,
            PlaintextPrivateKeyCustodyConstraint custodyConstraint,
            String message) {
        super(message);
        this.reason = reason;
        this.configurationKey = configurationKey;
        this.custodyConstraint = custodyConstraint;
    }

    public static PlaintextCustodyConfigurationFailure missingAcknowledgement(String configurationKey) {
        return new PlaintextCustodyConfigurationFailure(
                Reason.ACKNOWLEDGEMENT_REQUIRED,
                configurationKey,
                null,
                "Restricted plaintext custody requires explicit acknowledgement via configuration key '"
                        + configurationKey + "'");
    }

    public static PlaintextCustodyConfigurationFailure prohibitedBy(
            PlaintextPrivateKeyCustodyConstraint custodyConstraint) {
        return new PlaintextCustodyConfigurationFailure(
                Reason.PLAINTEXT_PRIVATE_KEY_CUSTODY_PROHIBITED,
                null,
                custodyConstraint,
                "Active custody constraint sets plaintext private-key custody to " + custodyConstraint
                        + "; PlainFileKeyStoreAdapter is refused");
    }

    public static PlaintextCustodyConfigurationFailure unsupportedFilesystem() {
        return new PlaintextCustodyConfigurationFailure(
                Reason.UNSUPPORTED_FILESYSTEM,
                null,
                null,
                "Configured custody filesystem cannot enforce required POSIX permissions and ownership");
    }

    public Reason reason() {
        return reason;
    }

    public String configurationKey() {
        return configurationKey;
    }

    public PlaintextPrivateKeyCustodyConstraint custodyConstraint() {
        return custodyConstraint;
    }
}
