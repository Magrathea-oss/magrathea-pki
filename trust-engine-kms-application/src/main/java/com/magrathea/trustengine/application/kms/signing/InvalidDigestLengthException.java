package com.magrathea.trustengine.application.kms.signing;

/** Signals that a caller-supplied SHA-256 digest has an invalid length. */
public final class InvalidDigestLengthException extends IllegalArgumentException {
    InvalidDigestLengthException(int actualLength) {
        super("SHA-256 digest must be exactly 32 bytes, but was " + actualLength);
    }
}
