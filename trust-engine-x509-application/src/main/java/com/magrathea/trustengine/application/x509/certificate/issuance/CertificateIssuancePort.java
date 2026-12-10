package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.BasicConstraints;
import reactor.core.publisher.Mono;

/**
 * Inbound port for certificate issuance.
 *
 * <p>The port returns an {@link IssuedCertificateWithDer} application wrapper that
 * pairs the domain {@link IssuedCertificate} record with its DER-encoded byte array.
 * DER encoding is delegated to the application orchestrator; callers receive the
 * certificate and its DER bytes together.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public interface CertificateIssuancePort {
    Mono<IssuedCertificateWithDer> issue(CertificateIssuanceCommand command);

    /**
     * Issues a certificate for an intermediate CA, signed by the issuing CA.
     *
     * @param command       the issuance command specifying profile, subject, key, validity
     * @param caConstraints the basic constraints of the issuing CA (must have CA:TRUE)
     * @param caSubject     the subject DN of the issuing CA
     * @return a publisher of the issued certificate and DER encoding; when pathLength
     *         exceeds the CA constraint, it signals {@link CertificateIssuanceRejectedException}
     *         carrying {@link com.magrathea.trustengine.x509.certificate.issuance.IssuanceError.PathLengthViolation}
     */
    Mono<IssuedCertificateWithDer> issueIntermediate(
            CertificateIssuanceCommand command,
            BasicConstraints caConstraints,
            String caSubject);

    /**
     * Issues a certificate for an end-entity, signed by the issuing CA.
     *
     * @param command       the issuance command specifying profile, subject, key, validity
     * @param caConstraints the basic constraints of the issuing CA (must have CA:TRUE)
     * @param caSubject     the subject DN of the issuing CA
     * @return the issued certificate wrapped with its DER encoding
     * @throws IllegalArgumentException if the profile is unknown, CA key is not found,
     *         CA certificate is expired, or the issuing CA does not have CA:TRUE
     */
    Mono<IssuedCertificateWithDer> issueEndEntity(
            CertificateIssuanceCommand command,
            BasicConstraints caConstraints,
            String caSubject);
}
