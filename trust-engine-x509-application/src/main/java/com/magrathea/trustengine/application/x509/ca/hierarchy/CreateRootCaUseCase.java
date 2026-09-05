package com.magrathea.trustengine.application.x509.ca.hierarchy;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import java.util.Objects;

/**
 * Use case that orchestrates creating a root CA with a self-signed certificate
 * by delegating to the domain {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001.
 */
public final class CreateRootCaUseCase implements CaHierarchyManagementPort {

    private final TbsDerEncoder tbsDerEncoder;
    private final SigningService signingService;
    private final CaHierarchyRepository repository;

    public CreateRootCaUseCase(
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CaHierarchyRepository repository) {
        this.tbsDerEncoder = Objects.requireNonNull(tbsDerEncoder, "tbsDerEncoder must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    @Override
    public CreateRootCaResult createRootCa(CreateRootCaCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            CaHierarchyService.createRootCa(
                    command.identity(),
                    command.profile(),
                    new SigningKeyReference(command.caKeyHandle().token()),
                    command.profileId(),
                    tbsDerEncoder,
                    signingService,
                    repository);

            // Retrieve the stored entry to return in the result
            var stored = repository.findByIdentity(command.identity());
            if (stored.isEmpty()) {
                return new CreateRootCaResult.Failure("ROOT_CA_NOT_STORED");
            }
            return new CreateRootCaResult.Success(stored.get());
        } catch (IllegalArgumentException e) {
            return new CreateRootCaResult.Failure(e.getMessage());
        }
    }

    @Override
    public CreateIntermediateCaResult createIntermediateCa(CreateIntermediateCaCommand command) {
        throw new UnsupportedOperationException("Use CreateIntermediateCaUseCase");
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
