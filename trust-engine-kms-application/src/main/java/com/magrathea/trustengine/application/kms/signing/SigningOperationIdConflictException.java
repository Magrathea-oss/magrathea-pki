package com.magrathea.trustengine.application.kms.signing;

/** Typed rejection for reuse of a signing operation identity with a different request binding. */
public final class SigningOperationIdConflictException extends RuntimeException {
    public static final String REASON = "SIGNING_OPERATION_ID_CONFLICT";

    public SigningOperationIdConflictException() {
        super(REASON);
    }

    public String reason() {
        return REASON;
    }
}
