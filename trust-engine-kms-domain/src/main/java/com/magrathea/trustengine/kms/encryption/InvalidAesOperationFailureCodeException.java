package com.magrathea.trustengine.kms.encryption;

public final class InvalidAesOperationFailureCodeException extends IllegalArgumentException {
    private static final String CODE = "INVALID_AES_OPERATION_FAILURE_CODE";
    private static final String MESSAGE =
            "AesOperationFailureCode wire token must be one of the defined exact values";

    InvalidAesOperationFailureCodeException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
