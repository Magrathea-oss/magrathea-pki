package com.magrathea.trustengine.application.kms.encryption;

/** Provider-neutral fail-closed encryption failure without secret or provider diagnostics. */
public final class EncryptionProviderFailureException extends RuntimeException {
    public static final String CODE = "ENCRYPTION_PROVIDER_FAILURE";

    public EncryptionProviderFailureException() {
        super("Encryption provider operation failed");
    }

    public String code() {
        return CODE;
    }
}
