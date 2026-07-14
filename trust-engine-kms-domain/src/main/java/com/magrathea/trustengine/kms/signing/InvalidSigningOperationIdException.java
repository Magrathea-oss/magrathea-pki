package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningOperationIdException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_OPERATION_ID";
    private static final String MESSAGE =
            "SigningOperationId must be a canonical 16-byte unpadded base64url token";

    InvalidSigningOperationIdException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
