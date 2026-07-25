package com.magrathea.trustengine.application.kms.encryption;

/** Stable output-withholding result when terminal encryption-use audit is not durable. */
public final class EncryptionAuditCommitFailureException extends IllegalStateException {
    private static final String CODE = "ENCRYPTION_AUDIT_COMMIT_FAILURE";

    public EncryptionAuditCommitFailureException(Throwable cause) {
        super("Encryption terminal audit could not be committed", cause);
    }

    public String code() {
        return CODE;
    }
}
