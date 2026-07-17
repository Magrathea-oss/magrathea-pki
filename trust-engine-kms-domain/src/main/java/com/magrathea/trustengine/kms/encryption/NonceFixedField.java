package com.magrathea.trustengine.kms.encryption;

import java.util.Arrays;

public record NonceFixedField(byte[] bytes) {
    private static final int REQUIRED_LENGTH = 8;

    public NonceFixedField {
        if (bytes == null || bytes.length != REQUIRED_LENGTH) {
            throw new InvalidNonceFixedFieldException();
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
                || candidate instanceof NonceFixedField other
                && Arrays.equals(bytes, other.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }
}
