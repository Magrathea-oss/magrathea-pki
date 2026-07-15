package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningRequestBindingComparisonException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_REQUEST_BINDING_COMPARISON";
    private static final String MESSAGE = "SigningRequestBinding comparison requires a non-null binding";

    InvalidSigningRequestBindingComparisonException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
