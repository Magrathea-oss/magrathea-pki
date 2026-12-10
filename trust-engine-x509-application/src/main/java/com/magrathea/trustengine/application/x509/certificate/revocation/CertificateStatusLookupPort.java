package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import reactor.core.publisher.Mono;

/**
 * Application-owned lookup boundary for issuer-scoped certificate status.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public interface CertificateStatusLookupPort {

    /**
     * Find the current status for an issuer-scoped certificate identity.
     * An empty {@code Mono} means that the certificate is unknown.
     *
     * @param certificateId stable issuer and numeric serial identity
     * @return zero or one current certificate status
     */
    Mono<CertificateStatus> findByCertificateId(CertificateId certificateId);
}
