package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import reactor.core.publisher.Mono;

/**
 * Application-owned persistence boundary for CA hierarchy entries.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001, -002, -007, and -008.
 */
public interface CaHierarchyEntryRepositoryPort {

    /**
     * Persists an entry.
     *
     * @param entry the CA hierarchy entry
     * @return completion after persistence
     */
    Mono<Void> save(CaEntry entry);

    /**
     * Loads an entry by its domain identity.
     *
     * @param identity the CA identity
     * @return the entry, or an empty result when it is absent
     */
    Mono<CaEntry> loadByIdentity(CaIdentity identity);
}
