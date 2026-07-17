package com.magrathea.trustengine.kms.encryption;

public final class InvalidNonceFixedFieldException extends IllegalArgumentException {
    private static final String CODE = "INVALID_NONCE_FIXED_FIELD";
    private static final String MESSAGE =
            "NonceFixedField must contain exactly 8 opaque bytes";

    InvalidNonceFixedFieldException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
