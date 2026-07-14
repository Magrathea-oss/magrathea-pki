package com.magrathea.trustengine.kms.signing;

import java.util.Arrays;

public record SigningRequestFingerprint(byte[] bytes) {
    private static final int REQUIRED_LENGTH = 32;

    public SigningRequestFingerprint {
        if (bytes == null || bytes.length != REQUIRED_LENGTH) {
            throw new InvalidSigningRequestFingerprintException();
        }
        bytes = bytes.clone();
    }

    @Override
    public byte[] bytes() {
        return bytes.clone();
    }

    @Override
    public boolean equals(Object candidate) {
        return this == candidate
                || candidate instanceof SigningRequestFingerprint other
                && Arrays.equals(bytes, other.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }
}
