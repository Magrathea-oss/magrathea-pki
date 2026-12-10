package com.magrathea.trustengine.application.x509.ca.hierarchy;

import java.util.Objects;
import reactor.core.publisher.Mono;

/**
 * Use case that loads the CA hierarchy projection through its application query port.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-003.
 */
public final class ListHierarchyUseCase implements ListHierarchyPort {

    private final CaHierarchyProjectionQueryPort projectionQuery;

    public ListHierarchyUseCase(CaHierarchyProjectionQueryPort projectionQuery) {
        this.projectionQuery = Objects.requireNonNull(projectionQuery, "projectionQuery must not be null");
    }

    @Override
    public Mono<ListHierarchyResult> listHierarchy(ListHierarchyCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return Mono.defer(projectionQuery::loadHierarchy)
                .<ListHierarchyResult>map(ListHierarchyResult.Success::new)
                .onErrorResume(error -> Mono.just(new ListHierarchyResult.Failure(error.getMessage())));
    }
}
