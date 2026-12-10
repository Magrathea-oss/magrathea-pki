package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException.Reason;

/**
 * Sealed interface for status-check errors at the application level.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public sealed interface StatusError {

    /**
     * The certificate serial number was not found in any status repository.
     *
     * @param serialNumber the queried serial number
     */
    record CertificateNotFound(String serialNumber) implements StatusError {}

    record ResponderProfileRejected(Reason reason) implements StatusError {}
}
