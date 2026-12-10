package com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.ca.identity.CaId;

/** Sealed interface for semantic revocation errors. */
public sealed interface RevocationError {

    /** The CRL belongs to a different CA than the requested issuer. */
    record CrlScopeViolation(CaId expectedIssuer, CaId actualIssuer) implements RevocationError {}
}
