package com.magrathea.trustengine.application.x509.ca.hierarchy;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import java.util.Objects;

/**
 * Use case that orchestrates creating an intermediate CA under a root CA
 * by delegating to the domain {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-002, REQ-X509-CA-HIERARCHY-005, REQ-X509-CA-HIERARCHY-006.
 */
public final class CreateIntermediateCaUseCase implements CaHierarchyManagementPort {

    private final TbsDerEncoder tbsDerEncoder;
    private final SigningService signingService;
    private final CaHierarchyRepository repository;

    public CreateIntermediateCaUseCase(
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CaHierarchyRepository repository) {
        this.tbsDerEncoder = Objects.requireNonNull(tbsDerEncoder, "tbsDerEncoder must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    @Override
    public CreateRootCaResult createRootCa(CreateRootCaCommand command) {
        throw new UnsupportedOperationException("Use CreateRootCaUseCase");
    }

    @Override
    public CreateIntermediateCaResult createIntermediateCa(CreateIntermediateCaCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        CaHierarchyError error = CaHierarchyService.createIntermediateCa(
                command.identity(),
                command.profile(),
                new SigningKeyReference(command.caKeyHandle().token()),
                command.profileId(),
                command.parentIdentity(),
                tbsDerEncoder,
                signingService,
                repository);

        if (error != null) {
            return new CreateIntermediateCaResult.Failure(error);
        }

        var stored = repository.findByIdentity(command.identity());
        if (stored.isEmpty()) {
            return new CreateIntermediateCaResult.Failure(
                    new CaHierarchyError.ParentIsNotCa(command.parentIdentity()));
        }
        return new CreateIntermediateCaResult.Success(stored.get());
    }

    @Override
    public ListHierarchyResult listHierarchy(ListHierarchyCommand command) {
        throw new UnsupportedOperationException("Use ListHierarchyUseCase");
    }

    @Override
    public FindCaResult findCa(FindCaCommand command) {
        throw new UnsupportedOperationException("Use FindCaUseCase");
    }

    @Override
    public CrossCertifyResult crossCertify(CrossCertifyCommand command) {
        throw new UnsupportedOperationException("Use CrossCertifyUseCase");
    }

    @Override
    public RenewCaCertificateResult renewCaCertificate(RenewCaCertificateCommand command) {
        throw new UnsupportedOperationException("Use RenewCaCertificateUseCase");
    }
}
