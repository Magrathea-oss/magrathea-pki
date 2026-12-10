package com.magrathea.trustengine.application.x509.certificate.revocation;

/**
 * Sealed result type for CRL generation operations.
 *
 * <p>Traceability: UC-X509-CERT-REVOCATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * [[UC-X509-CERT-REVOCATION]] and [[REQ-X509-CERT-REVOCATION-001]] through
 * [[REQ-X509-CERT-REVOCATION-005]], [[REQ-X509-CERT-REVOCATION-009]].
 */
public sealed interface GenerateCrlResult {

    /**
     * Successful CRL generation.
     *
     * @param document the semantic CRL and standards-based DER artifact
     */
    record Success(CrlDocument document) implements GenerateCrlResult {}

    /**
     * CRL generation failed.
     *
     * @param error details of the failure
     */
    record Failure(CrlError error) implements GenerateCrlResult {}
}
