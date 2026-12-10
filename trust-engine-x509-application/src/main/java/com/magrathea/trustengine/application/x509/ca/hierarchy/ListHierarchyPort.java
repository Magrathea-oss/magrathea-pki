package com.magrathea.trustengine.application.x509.ca.hierarchy;

import reactor.core.publisher.Mono;

/**
 * Inbound port for the CA hierarchy listing use case.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-003.
 */
public interface ListHierarchyPort {

    /**
     * Lists root and intermediate CAs in hierarchy order.
     *
     * @param command the list-hierarchy command
     * @return a reactive result for the hierarchy listing
     */
    Mono<ListHierarchyResult> listHierarchy(ListHierarchyCommand command);
}
