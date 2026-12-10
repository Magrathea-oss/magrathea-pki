package com.magrathea.trustengine.application.kms.signing;

/** Reports a malformed fixed-width signing request fingerprint at an application boundary. */
public final class InvalidSigningRequestFingerprintEncodingException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_REQUEST_FINGERPRINT";
    private static final String MESSAGE =
            "Encoded signing request fingerprint must contain exactly 32 bytes";

    public InvalidSigningRequestFingerprintEncodingException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
