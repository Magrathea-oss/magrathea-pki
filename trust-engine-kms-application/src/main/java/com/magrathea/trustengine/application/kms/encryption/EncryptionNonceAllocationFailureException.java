package com.magrathea.trustengine.application.kms.encryption;

/** Stable fail-closed result for every non-exhaustion MAGNONCE allocation-boundary failure. */
public final class EncryptionNonceAllocationFailureException extends IllegalStateException {
    private static final String CODE = "ENCRYPTION_NONCE_ALLOCATION_FAILURE";

    public EncryptionNonceAllocationFailureException() {
        super("Encryption nonce allocation is unavailable");
    }

    public EncryptionNonceAllocationFailureException(Throwable cause) {
        super("Encryption nonce allocation is unavailable", cause);
    }

    public String code() {
        return CODE;
    }
}
