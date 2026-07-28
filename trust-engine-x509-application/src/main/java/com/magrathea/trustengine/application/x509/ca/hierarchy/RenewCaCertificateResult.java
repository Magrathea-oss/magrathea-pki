package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;

/**
 * Sealed result type for renew-CA-certificate operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-008.
 */
public sealed interface RenewCaCertificateResult {

    /**
     * Successful renewal of a CA certificate.
     *
     * @param renewedCertificate the renewed certificate
     */
    record Success(IssuedCertificate renewedCertificate) implements RenewCaCertificateResult {}

    /**
     * CA certificate renewal failed.
     *
     * @param reason details of the failure
     */
    record Failure(String reason) implements RenewCaCertificateResult {}
}
