package com.magrathea.trustengine.application.x509.certificate.revocation;

import reactor.core.publisher.Mono;

/**
 * Inbound port for OCSP (Online Certificate Status Protocol) response generation.
 *
 * <p>Traceability: UC-X509-OCSP-STATUS; feature
 * {@code features/x509/certificate-revocation.feature}; ARC42 requirements appendix,
 * REQ-X509-REVOCATION-OCSP-001.
 */
public interface OcspResponsePort {

    /**
     * Check the certificate status and generate an OCSP response.
     *
     * @param command the status check command containing the issuer-scoped certificate identity
     * @return zero or one check result, either an OCSP response or a status error
     */
    Mono<CheckStatusResult> checkStatus(CheckStatusCommand command);
}
