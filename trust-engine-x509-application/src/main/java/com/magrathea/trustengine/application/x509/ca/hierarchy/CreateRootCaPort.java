package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Inbound port for creating and persisting a root CA.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001.
 */
public interface CreateRootCaPort {

    /**
     * Creates a root CA and returns the persisted entry.
     *
     * @param command the root-CA creation command
     * @return the result of root-CA creation
     */
    Mono<CreateRootCaResult> createRootCa(CreateRootCaCommand command);
}
