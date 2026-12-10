package com.magrathea.trustengine.application.x509.ca.hierarchy;

import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * Use case that finds a CA by its subject through the application query port.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 */
public final class FindCaUseCase implements CaHierarchyQueryPort {

    private final CaEntryBySubjectQueryPort entryQuery;

    public FindCaUseCase(CaEntryBySubjectQueryPort entryQuery) {
        this.entryQuery = Objects.requireNonNull(entryQuery, "entryQuery must not be null");
    }

    @Override
    public Mono<FindCaResult> findCa(FindCaCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        return Mono.defer(() -> entryQuery.findBySubject(command.subject()))
                .<FindCaResult>map(entry -> new FindCaResult.Success(Optional.of(entry)))
                .defaultIfEmpty(new FindCaResult.Success(Optional.empty()))
                .onErrorResume(error -> Mono.just(new FindCaResult.Failure(error.getMessage())));
    }
}
