package com.magrathea.trustengine.kms.encryption;

public final class InvalidAesKeyUseAuditEventException extends IllegalArgumentException {
    private static final String CODE = "INVALID_AES_KEY_USE_AUDIT_EVENT";
    private static final String MESSAGE =
            "AesKeyUseAuditEvent requires non-null fields, a nonblank caller identity, "
                    + "ENCRYPT or DECRYPT, and AES_256_GCM";

    InvalidAesKeyUseAuditEventException() {
        super(MESSAGE);
    }

    /** Creates the typed event error for an inadmissible caller identity. */
    public static InvalidAesKeyUseAuditEventException invalidCallerIdentity() {
        return new InvalidAesKeyUseAuditEventException();
    }

    public String code() {
        return CODE;
    }
}
