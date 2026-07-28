package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import java.util.Optional;

/**
 * Sealed result type for find-CA operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 */
public sealed interface FindCaResult {

    /**
     * Successful find of a CA entry.
     *
     * @param entry the found CA entry, if present
     */
    record Success(Optional<CaEntry> entry) implements FindCaResult {}

    /**
     * Find operation failed.
     *
     * @param reason details of the failure
     */
    record Failure(String reason) implements FindCaResult {}
}
