package com.magrathea.trustengine.application.kms.encryption.profile;

/** Stable refusal at AES profile admission or operation selection. */
public final class AesProfileException extends RuntimeException {
    public enum Reason {
        INVALID_DOCUMENT,
        PROFILE_UNAVAILABLE,
        OPERATION_NOT_PERMITTED
    }

    private final Reason reason;

    public AesProfileException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
