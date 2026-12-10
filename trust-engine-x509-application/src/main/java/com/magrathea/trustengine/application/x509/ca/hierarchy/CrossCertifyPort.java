package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Inbound port for CA cross-certification.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-007.
 */
public interface CrossCertifyPort {

    Mono<CrossCertifyResult> crossCertify(CrossCertifyCommand command);
}
