package com.magrathea.trustengine.kms.signing;

public final class InvalidSigningRequestFingerprintException extends IllegalArgumentException {
    private static final String CODE = "INVALID_SIGNING_REQUEST_FINGERPRINT";
    private static final String MESSAGE =
            "SigningRequestFingerprint must contain exactly 32 opaque bytes";

    InvalidSigningRequestFingerprintException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
