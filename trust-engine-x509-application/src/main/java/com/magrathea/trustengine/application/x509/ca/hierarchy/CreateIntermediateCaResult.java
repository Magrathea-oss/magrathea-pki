package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;

/**
 * Sealed result type for create-intermediate-CA operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-002, REQ-X509-CA-HIERARCHY-005, REQ-X509-CA-HIERARCHY-006.
 */
public sealed interface CreateIntermediateCaResult {

    /**
     * Successful creation of an intermediate CA.
     *
     * @param entry the created CA entry
     */
    record Success(CaEntry entry) implements CreateIntermediateCaResult {}

    /**
     * Intermediate CA creation failed with a typed error.
     *
     * @param error the typed hierarchy error
     */
    record Failure(CaHierarchyError error) implements CreateIntermediateCaResult {}
}
