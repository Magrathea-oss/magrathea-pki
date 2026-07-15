package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningAuditEventIdException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_AUDIT_EVENT_ID";
    private static final String MESSAGE =
            "SigningAuditEventId requires a non-null operationId and phase";

    InvalidSigningAuditEventIdException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
