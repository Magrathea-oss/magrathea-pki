package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

/** A stable refusal at issuer signing profile admission or resolution. */
public final class IssuerSigningProfileException extends IllegalArgumentException {
    public enum Reason {
        MISSING_PROFILE("Issuer YAML signing profile is required"),
        MISSING_SUITE("Issuer YAML signing profile must select a signature suite"),
        INVALID_YAML("Invalid issuer YAML signing profile"),
        UNKNOWN_SUITE("Unknown issuer YAML signature suite"),
        POLICY_UNAVAILABLE("Active issuer signing deployment policy is unavailable"),
        PROFILE_DENIED("Active deployment policy denies the issuer signing profile"),
        KEY_UNAVAILABLE("Managed issuer signing key is not available for signing"),
        INCOMPATIBLE_KEY("Managed signing key is incompatible with the issuer signature suite");

        private final String message;

        Reason(String message) {
            this.message = message;
        }
    }

    private final Reason reason;

    public IssuerSigningProfileException(Reason reason) {
        super(reason.message);
        this.reason = reason;
    }

    public IssuerSigningProfileException(Reason reason, Throwable cause) {
        super(reason.message, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
