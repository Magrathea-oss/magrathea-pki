package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchy;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import java.util.Objects;

/**
 * Use case that orchestrates listing the CA hierarchy showing root and
 * intermediate CAs in order by delegating to the domain
 * {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-003.
 */
public final class ListHierarchyUseCase implements CaHierarchyQueryPort {

    private final CaHierarchyRepository repository;

    public ListHierarchyUseCase(CaHierarchyRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    @Override
    public ListHierarchyResult listHierarchy(ListHierarchyCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            CaHierarchy hierarchy = CaHierarchyService.listHierarchy(repository);
            return new ListHierarchyResult.Success(hierarchy);
        } catch (Exception e) {
            return new ListHierarchyResult.Failure(e.getMessage());
        }
    }

    @Override
    public FindCaResult findCa(FindCaCommand command) {
        throw new UnsupportedOperationException("Use FindCaUseCase");
    }
}
