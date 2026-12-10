package com.magrathea.trustengine.application.kms.kem;

/** Typed failure at the Key Management KEM boundary. */
public final class KemException extends RuntimeException {
    public enum Reason {
        PROFILE_UNAVAILABLE, PROFILE_DENIED, INCOMPATIBLE_KEY, INVALID_ENCAPSULATION, PROVIDER_UNAVAILABLE
    }

    private final Reason reason;

    public KemException(Reason reason) {
        super(reason.name());
        this.reason = reason;
    }

    public Reason reason() { return reason; }
}
