package com.magrathea.trustengine.application.kms.signing;

import java.util.Arrays;
import java.util.Objects;

/** Immutable application value for caller-supplied SHA-256 signing input. */
public record Sha256PrehashedDigest(byte[] bytes) {
    private static final int REQUIRED_LENGTH = 32;

    public Sha256PrehashedDigest {
        Objects.requireNonNull(bytes, "bytes must not be null");
        if (bytes.length != REQUIRED_LENGTH) {
            throw new InvalidDigestLengthException(bytes.length);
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
                || candidate instanceof Sha256PrehashedDigest other
                && Arrays.equals(bytes, other.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }
}
