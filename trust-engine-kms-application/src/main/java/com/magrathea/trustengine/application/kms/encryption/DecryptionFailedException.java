package com.magrathea.trustengine.application.kms.encryption;

/** Code-only provider-neutral decryption failure without plaintext or diagnostic detail. */
public final class DecryptionFailedException extends RuntimeException {
    public static final String CODE = "DECRYPTION_FAILED";

    public DecryptionFailedException() {
        super(null, null, false, false);
    }

    public String code() {
        return CODE;
    }
}
