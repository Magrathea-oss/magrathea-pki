package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningOperationTransitionException extends IllegalStateException {
    private static final String CODE = "INVALID_SIGNING_OPERATION_TRANSITION";
    private static final String MESSAGE = "Signing operation transition is invalid";

    InvalidSigningOperationTransitionException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
