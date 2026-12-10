package com.magrathea.trustengine.kms.key;

public final class InvalidKeyHandleException extends IllegalArgumentException {
    private static final String MESSAGE =
            "KeyHandle token must be non-empty and contain well-formed Unicode";

    InvalidKeyHandleException() {
        super(MESSAGE);
    }
}
