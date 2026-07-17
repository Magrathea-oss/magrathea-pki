package com.magrathea.trustengine.kms.encryption;

public final class InvalidMagraeadEnvelopeException extends IllegalArgumentException {
    private static final String CODE = "INVALID_MAGRAEAD_ENVELOPE";
    private static final String MESSAGE = "MAGRAEAD envelope is invalid";

    InvalidMagraeadEnvelopeException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
