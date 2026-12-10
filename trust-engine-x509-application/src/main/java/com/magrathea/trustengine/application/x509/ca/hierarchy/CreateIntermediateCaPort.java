package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Reactive inbound port for intermediate CA creation.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-002, REQ-X509-CA-HIERARCHY-005, and
 * REQ-X509-CA-HIERARCHY-006.
 */
public interface CreateIntermediateCaPort {

    Mono<CreateIntermediateCaResult> createIntermediateCa(CreateIntermediateCaCommand command);
}
