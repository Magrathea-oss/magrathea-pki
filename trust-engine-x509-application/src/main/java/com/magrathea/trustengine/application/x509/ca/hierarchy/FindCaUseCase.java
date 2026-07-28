package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import java.util.Objects;
import java.util.Optional;

/**
 * Use case that orchestrates finding a CA by its subject Distinguished Name
 * by delegating to the domain {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-004.
 */
public final class FindCaUseCase implements CaHierarchyQueryPort {

    private final CaHierarchyRepository repository;

    public FindCaUseCase(CaHierarchyRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    @Override
    public ListHierarchyResult listHierarchy(ListHierarchyCommand command) {
        throw new UnsupportedOperationException("Use ListHierarchyUseCase");
    }

    @Override
    public FindCaResult findCa(FindCaCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            Optional<CaEntry> entry = CaHierarchyService.findCaBySubject(
                    command.subject(), repository);
            return new FindCaResult.Success(entry);
        } catch (Exception e) {
            return new FindCaResult.Failure(e.getMessage());
        }
    }
}
