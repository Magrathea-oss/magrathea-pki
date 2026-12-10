package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Inbound port for finding a CA by subject.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 */
public interface CaHierarchyQueryPort {

    /**
     * Finds a CA by its subject Distinguished Name.
     *
     * @param command the find-CA command
     * @return the find result
     */
    Mono<FindCaResult> findCa(FindCaCommand command);
}
