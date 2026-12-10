package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Inbound port for CA certificate renewal.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-008.
 */
public interface RenewCaCertificatePort {

    Mono<RenewCaCertificateResult> renewCaCertificate(RenewCaCertificateCommand command);
}
