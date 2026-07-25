package com.magrathea.trustengine.kms.encryption;

public final class InvalidNonceAuthorityStateBasenameException extends IllegalArgumentException {
    private static final String CODE = "INVALID_NONCE_AUTHORITY_STATE_BASENAME";
    private static final String MESSAGE = "NONCE authority-state basename is invalid";

    InvalidNonceAuthorityStateBasenameException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
