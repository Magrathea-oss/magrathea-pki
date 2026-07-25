package com.magrathea.trustengine.kms.encryption;

public final class InvalidAuditEnvelopeException extends IllegalArgumentException {
    private static final String CODE = "INVALID_AUDIT_ENVELOPE";
    private static final String MESSAGE = "Audit envelope is invalid";

    InvalidAuditEnvelopeException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
