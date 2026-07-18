package com.magrathea.trustengine.kms.encryption;

public final class InvalidMagnonceAuthorityException extends IllegalArgumentException {
    private static final String CODE = "INVALID_MAGNONCE_AUTHORITY";
    private static final String MESSAGE = "MAGNONCE authority values are invalid";

    InvalidMagnonceAuthorityException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
