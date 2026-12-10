package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

import java.util.Objects;

/** Admitted immutable issuer profile, identified by the digest of its exact source document. */
public record IssuerSigningProfile(String revision, IssuerSignatureSuite suite) {
    public IssuerSigningProfile {
        Objects.requireNonNull(revision, "revision");
        Objects.requireNonNull(suite, "suite");
    }
}
