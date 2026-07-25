package com.magrathea.trustengine.application.kms.encryption;

/** Request-boundary rejection issued before encryption admission or any downstream effect. */
public final class EncryptionPlaintextBoundaryException extends IllegalArgumentException {
    public static final String CODE = "ENCRYPTION_PLAINTEXT_OUT_OF_BOUNDS";

    public EncryptionPlaintextBoundaryException() {
        super("Encryption plaintext is outside supported bounds");
    }

    public String code() {
        return CODE;
    }
}
