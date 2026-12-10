package com.magrathea.trustengine.application.kms.signing.profile;

/** Typed refusal at YAML admission, policy evaluation or operation selection. */
public final class ContentProfileException extends RuntimeException {
    public enum Reason {
        INVALID_DOCUMENT, PROFILE_UNAVAILABLE, PROFILE_DENIED, OPERATION_NOT_PERMITTED, INCOMPATIBLE_KEY
    }

    private final Reason reason;

    public ContentProfileException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
