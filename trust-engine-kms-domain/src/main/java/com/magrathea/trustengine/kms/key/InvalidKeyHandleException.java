package com.magrathea.trustengine.kms.key;

public final class InvalidKeyHandleException extends IllegalArgumentException {
    private static final String MESSAGE =
            "KeyHandle token must be non-empty and not exceed 255 UTF-8 bytes";

    InvalidKeyHandleException() {
        super(MESSAGE);
    }
}
