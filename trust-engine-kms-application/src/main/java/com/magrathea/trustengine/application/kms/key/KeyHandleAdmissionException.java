package com.magrathea.trustengine.application.kms.key;

/** Reports that an untrusted token cannot be admitted as a canonical key handle. */
public final class KeyHandleAdmissionException extends IllegalArgumentException {
    public KeyHandleAdmissionException() {
        super("KeyHandle token must be non-empty and not exceed 255 UTF-8 bytes");
    }
}
