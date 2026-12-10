package com.magrathea.trustengine.application.kms.profile;

/** Stable refusal at the profile admission, generation or evidence boundary. */
public final class KeyBaseProfileException extends RuntimeException {
    public enum Reason {
        INVALID_DOCUMENT, INVALID_REVISION, PROFILE_UNAVAILABLE, PROFILE_DENIED, UNSUPPORTED_GENERATION,
        INCOMPATIBLE_USAGES, EVIDENCE_CONFLICT, EVIDENCE_UNAVAILABLE
    }

    private final Reason reason;

    public KeyBaseProfileException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public KeyBaseProfileException(Reason reason, Throwable cause) {
        super(reason.name(), cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
