package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.Crl;

/**
 * Sealed result type for CRL generation operations.
 *
 * <p>Traceability: UC-X509-CRL-GENERATION; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-CRL-001.
 */
public sealed interface GenerateCrlResult {

    /**
     * Successful CRL generation.
     *
     * @param crl the generated Certificate Revocation List
     */
    record Success(Crl crl) implements GenerateCrlResult {}

    /**
     * CRL generation failed.
     *
     * @param error details of the failure
     */
    record Failure(CrlError error) implements GenerateCrlResult {}
}
