package com.magrathea.trustengine.x509.certificate.revocation;

/**
 * Sealed interface for revocation-related errors.
 */
public sealed interface RevocationError {

    /**
     * The CA key was not found or not usable for signing.
     */
    record CaKeyNotFound() implements RevocationError {}

    /**
     * The CRL scope is invalid — certificates from a different CA are included.
     */
    record CrlScopeViolation(String caIssuer, String certificateIssuer) implements RevocationError {}
}
