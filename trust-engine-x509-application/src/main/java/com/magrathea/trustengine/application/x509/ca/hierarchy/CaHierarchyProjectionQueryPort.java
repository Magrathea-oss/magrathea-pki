package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import reactor.core.publisher.Mono;

/**
 * Outbound query port for loading the CA hierarchy projection.
 *
 * <p>ADR 0015 classifies {@link CaHierarchy} as a rebuildable projection; the
 * application owns its query boundary while infrastructure supplies the view.
 */
public interface CaHierarchyProjectionQueryPort {

    /**
     * Loads the current hierarchy projection.
     *
     * @return a reactive hierarchy, or an error from the query adapter
     */
    Mono<CaHierarchy> loadHierarchy();
}
