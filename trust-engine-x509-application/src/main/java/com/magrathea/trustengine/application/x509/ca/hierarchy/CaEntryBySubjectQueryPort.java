package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import reactor.core.publisher.Mono;

/**
 * Outbound query port for finding a CA entry by its subject.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 */
public interface CaEntryBySubjectQueryPort {

    /**
     * Finds the first CA entry with the requested subject.
     *
     * @param subject the subject Distinguished Name
     * @return a reactive result that is empty when no entry matches
     */
    Mono<CaEntry> findBySubject(String subject);
}
