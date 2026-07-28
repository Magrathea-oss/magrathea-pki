package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;

/**
 * Sealed result type for list-hierarchy operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-003.
 */
public sealed interface ListHierarchyResult {

    /**
     * Successful listing of the CA hierarchy.
     *
     * @param hierarchy the full CA hierarchy
     */
    record Success(CaHierarchy hierarchy) implements ListHierarchyResult {}

    /**
     * Hierarchy listing failed.
     *
     * @param reason details of the failure
     */
    record Failure(String reason) implements ListHierarchyResult {}
}
