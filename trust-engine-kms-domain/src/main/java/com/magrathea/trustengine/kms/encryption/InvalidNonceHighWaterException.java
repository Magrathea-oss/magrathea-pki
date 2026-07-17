package com.magrathea.trustengine.kms.encryption;

public final class InvalidNonceHighWaterException extends IllegalArgumentException {
    private static final String CODE = "INVALID_NONCE_HIGH_WATER";
    private static final String MESSAGE =
            "NonceHighWater must be between 0 and 4294967296 inclusive";

    InvalidNonceHighWaterException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
