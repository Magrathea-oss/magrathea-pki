package com.magrathea.trustengine.application.kms.key;

/** Stable fail-closed result for unavailable or invalid durable nonce allocation. */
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
