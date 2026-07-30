package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.profile.BasicConstraints;

/**
 * Inbound port for certificate issuance.
 *
 * <p>The port returns an {@link IssuedCertificateWithDer} that pairs the domain
 * {@link IssuedCertificate} record with its DER-encoded byte array. DER encoding
 * is delegated to an outbound {@link CertificateDerEncoder} adapter.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public interface CertificateIssuancePort {
    IssuedCertificateWithDer issue(IssuanceRequest request);

    /**
     * Issues a certificate for an intermediate CA, signed by the issuing CA.
     *
     * @param request       the issuance request specifying profile, subject, key, validity
     * @param caConstraints the basic constraints of the issuing CA (must have CA:TRUE)
     * @param caSubject     the subject DN of the issuing CA
     * @return the issued certificate wrapped with its DER encoding
     * @throws IllegalArgumentException if the profile is unknown, CA key is not found,
     *         CA certificate is expired, or pathLength exceeds the CA constraint
     */
    IssuedCertificateWithDer issueIntermediate(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject);

    /**
     * Issues a certificate for an end-entity, signed by the issuing CA.
     *
     * @param request       the issuance request specifying profile, subject, key, validity
     * @param caConstraints the basic constraints of the issuing CA (must have CA:TRUE)
     * @param caSubject     the subject DN of the issuing CA
     * @return the issued certificate wrapped with its DER encoding
     * @throws IllegalArgumentException if the profile is unknown, CA key is not found,
     *         CA certificate is expired, or the issuing CA does not have CA:TRUE
     */
    IssuedCertificateWithDer issueEndEntity(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject);
}
