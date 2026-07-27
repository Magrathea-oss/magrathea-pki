package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;

/**
 * Inbound port for certificate issuance.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public interface CertificateIssuancePort {
    IssuedCertificate issue(IssuanceRequest request);
}
