package com.magrathea.trustengine.kms.key;

public final class InvalidKeyMetadataException extends IllegalArgumentException {
    private static final String CODE = "INVALID_KEY_METADATA";
    private static final String MESSAGE =
            "KeyMetadata requires non-null components and non-empty usages compatible with its algorithm";

    InvalidKeyMetadataException() {
        super(MESSAGE);
    }

    public String code() {
        return CODE;
    }
}
