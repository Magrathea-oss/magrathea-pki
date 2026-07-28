package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;

/**
 * Sealed result type for cross-certification operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-007.
 */
public sealed interface CrossCertifyResult {

    /**
     * Successful cross-certification.
     *
     * @param firstToSecond  the cross-certificate issued by the first CA to the second CA
     * @param secondToFirst  the cross-certificate issued by the second CA to the first CA
     */
    record Success(
            IssuedCertificate firstToSecond,
            IssuedCertificate secondToFirst) implements CrossCertifyResult {}

    /**
     * Cross-certification failed.
     *
     * @param reason details of the failure
     */
    record Failure(String reason) implements CrossCertifyResult {}
}
