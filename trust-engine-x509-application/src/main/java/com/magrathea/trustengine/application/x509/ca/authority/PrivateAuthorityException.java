package com.magrathea.trustengine.application.x509.ca.authority;

/** Stable failure at the authority provisioning or storage boundary. */
public final class PrivateAuthorityException extends RuntimeException {
    public enum Reason {
        CONFLICT, INVALID_PROFILE, INVALID_PARENT, SIGNING_KEY_UNAVAILABLE, STATE_UNAVAILABLE
    }

    private final Reason reason;

    public PrivateAuthorityException(Reason reason) {
        this(reason, null);
    }

    public PrivateAuthorityException(Reason reason, Throwable cause) {
        super(reason.name(), cause);
        this.reason = reason;
    }

    public Reason reason() { return reason; }
}
