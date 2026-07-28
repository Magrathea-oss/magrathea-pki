package com.magrathea.trustengine.application.x509.ca.hierarchy;

/**
 * Inbound port for CA hierarchy query operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-003, REQ-X509-CA-HIERARCHY-004.
 */
public interface CaHierarchyQueryPort {

    /**
     * Lists the CA hierarchy showing root and intermediate CAs in order.
     *
     * @param command the list-hierarchy command
     * @return the hierarchy listing result
     */
    ListHierarchyResult listHierarchy(ListHierarchyCommand command);

    /**
     * Finds a CA by its subject Distinguished Name.
     *
     * @param command the find-CA command
     * @return the find result
     */
    FindCaResult findCa(FindCaCommand command);
}
