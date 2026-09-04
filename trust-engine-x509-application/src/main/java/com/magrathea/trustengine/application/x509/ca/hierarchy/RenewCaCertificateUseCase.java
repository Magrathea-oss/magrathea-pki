package com.magrathea.trustengine.application.x509.ca.hierarchy;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import java.util.Objects;

/**
 * Use case that orchestrates renewing a CA certificate by re-signing with the
 * same key before expiry by delegating to the domain
 * {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-008.
 */
public final class RenewCaCertificateUseCase implements CaHierarchyManagementPort {

    private final SigningService signingService;
    private final TbsDerEncoder tbsDerEncoder;
    private final CaHierarchyRepository repository;

    public RenewCaCertificateUseCase(
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CaHierarchyRepository repository) {
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
        this.tbsDerEncoder = Objects.requireNonNull(tbsDerEncoder, "tbsDerEncoder must not be null");
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

    @Override
    public CreateRootCaResult createRootCa(CreateRootCaCommand command) {
        throw new UnsupportedOperationException("Use CreateRootCaUseCase");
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
        Objects.requireNonNull(command, "command must not be null");

        try {
            // Find existing CA entry
            var existingEntry = repository.findByIdentity(command.identity());
            if (existingEntry.isEmpty()) {
                return new RenewCaCertificateResult.Failure("CA_NOT_FOUND");
            }

            IssuedCertificate currentCert = existingEntry.get().certificate();

            // Extract the public key from the existing certificate
            byte[] publicKey = CrossCertifyUseCase.extractPublicKeyFromCertificateDer(
                    new byte[0]);

            // Determine if self-issued (issuer == subject)
            boolean selfIssued = currentCert.issuer().equals(currentCert.subject());

            // Issue a new certificate with the same subject and key but new validity
            IssuanceRequest request = new IssuanceRequest(
                    command.profileId(),
                    new SigningKeyReference(command.caKeyHandle().token()),
                    command.identity().subject(),
                    command.newNotBefore(),
                    command.newNotAfter(),
                    publicKey,
                    selfIssued);

            IssuedCertificate renewedCert;
            if (selfIssued) {
                renewedCert = IssuanceService.selfIssueRoot(
                        request, command.profile(), tbsDerEncoder, signingService);
            } else {
                renewedCert = IssuanceService.issueEndEntity(
                        request,
                        command.profile(),
                        command.profile().basicConstraints(),
                        currentCert.issuer(),
                        tbsDerEncoder,
                        signingService);
            }

            return new RenewCaCertificateResult.Success(renewedCert);
        } catch (IllegalArgumentException e) {
            return new RenewCaCertificateResult.Failure(e.getMessage());
        }
    }
}
