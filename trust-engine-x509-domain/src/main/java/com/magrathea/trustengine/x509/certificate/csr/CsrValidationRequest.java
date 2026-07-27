package com.magrathea.trustengine.x509.certificate.csr;

/**
 * Request to validate a CSR against expected algorithm and signature.
 */
public record CsrValidationRequest(
        CertificateSigningRequest csr,
        String expectedAlgorithm) {
}
