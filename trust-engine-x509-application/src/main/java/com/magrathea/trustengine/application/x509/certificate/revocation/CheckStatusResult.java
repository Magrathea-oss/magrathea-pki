package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.OcspResponse;

/**
 * Sealed result type for certificate status check operations.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public sealed interface CheckStatusResult {

    /**
     * Successful status check.
     *
     * @param ocspResponse the OCSP response with the certificate status
     */
    record Success(OcspResponse ocspResponse) implements CheckStatusResult {}

    /**
     * Status check failed.
     *
     * @param error details of the failure
     */
    record Failure(StatusError error) implements CheckStatusResult {}
}
