package com.magrathea.trustengine.kms.signing;

public final class InvalidDigestLengthException extends IllegalArgumentException {
    InvalidDigestLengthException(int actualLength) {
        super("SHA-256 digest must be exactly 32 bytes, but was " + actualLength);
    }
}
