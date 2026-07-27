package com.magrathea.trustengine.application.x509.certificate.revocation;

/**
 * Sealed interface for CRL generation errors at the application level.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 */
public sealed interface CrlError {

    /**
     * The CA key needed to sign the CRL was not found or is not usable.
     */
    record CaKeyNotFound() implements CrlError {}

    /**
     * The CRL scope is invalid — revocation records from a different CA were included.
     *
     * @param expectedCa the expected CA identity
     * @param actualCa   the actual CA identity found in the records
     */
    record CrlScopeViolation(String expectedCa, String actualCa) implements CrlError {}
}
