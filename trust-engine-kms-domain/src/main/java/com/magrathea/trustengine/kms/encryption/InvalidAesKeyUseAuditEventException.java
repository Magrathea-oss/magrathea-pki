package com.magrathea.trustengine.kms.encryption;

public final class InvalidAesKeyUseAuditEventException extends IllegalArgumentException {
    private static final String CODE = "INVALID_AES_KEY_USE_AUDIT_EVENT";
    private static final String MESSAGE =
            "AesKeyUseAuditEvent requires non-null fields, a nonblank caller identity of at "
                    + "most 512 strict UTF-8 bytes, ENCRYPT or DECRYPT, and AES_256_GCM";

    InvalidAesKeyUseAuditEventException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
