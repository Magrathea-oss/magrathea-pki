package com.magrathea.trustengine.kms.encryption;

public final class InvalidNonceAuthorityException extends IllegalArgumentException {
    private static final String CODE = "INVALID_NONCE_AUTHORITY";
    private static final String MESSAGE = "Nonce authority values are invalid";

    InvalidNonceAuthorityException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
