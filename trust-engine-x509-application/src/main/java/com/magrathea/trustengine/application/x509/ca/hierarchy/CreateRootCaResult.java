package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;

/**
 * Sealed result type for create-root-CA operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001.
 */
public sealed interface CreateRootCaResult {

    /**
     * Successful creation of a root CA.
     *
     * @param entry the created CA entry
     */
    record Success(CaEntry entry) implements CreateRootCaResult {}

    /**
     * Root CA creation failed.
     *
     * @param error details of the failure
     */
    record Failure(String reason) implements CreateRootCaResult {}
}
