package com.magrathea.trustengine.kms.encryption;

public final class InvalidMagnonceAuthorityStateBasenameException extends IllegalArgumentException {
    private static final String CODE = "INVALID_MAGNONCE_AUTHORITY_STATE_BASENAME";
    private static final String MESSAGE = "MAGNONCE authority-state basename is invalid";

    InvalidMagnonceAuthorityStateBasenameException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
