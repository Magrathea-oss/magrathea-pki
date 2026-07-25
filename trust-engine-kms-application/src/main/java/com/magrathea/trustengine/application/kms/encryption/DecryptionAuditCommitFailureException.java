package com.magrathea.trustengine.application.kms.encryption;

/** Provider-neutral failure raised when successful-decryption audit durability is not acknowledged. */
public final class DecryptionAuditCommitFailureException extends RuntimeException {
    public static final String CODE = "DECRYPTION_AUDIT_COMMIT_FAILURE";

    public DecryptionAuditCommitFailureException() {
        super("Decryption audit commitment failed");
    }

    public String code() {
        return CODE;
    }
}
