package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;

import java.util.Objects;

/**
 * Command to check the revocation status of a certificate via OCSP.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 *
 * @param certificateId the issuer-scoped identity of the certificate to check
 */
public record CheckStatusCommand(
        CertificateId certificateId) {

    public CheckStatusCommand {
        Objects.requireNonNull(certificateId, "certificateId must not be null");
    }
}
