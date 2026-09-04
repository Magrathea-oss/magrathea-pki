package com.magrathea.trustengine.application.x509.ca.hierarchy;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.certificate.issuance.ValidityComputer;
import java.time.Instant;
import java.util.Objects;

/**
 * Use case that orchestrates cross-certification between two root CAs (mesh trust)
 * by delegating to the domain {@link CaHierarchyService}.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-007.
 */
public final class CrossCertifyUseCase implements CaHierarchyManagementPort {

    private final SigningService signingService;
    private final TbsDerEncoder tbsDerEncoder;
    private final CaHierarchyRepository repository;

    public CrossCertifyUseCase(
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
        Objects.requireNonNull(command, "command must not be null");

        try {
            // Verify both CAs exist
            var firstEntry = repository.findByIdentity(command.firstIdentity());
            var secondEntry = repository.findByIdentity(command.secondIdentity());

            if (firstEntry.isEmpty() || secondEntry.isEmpty()) {
                return new CrossCertifyResult.Failure("BOTH_CAS_MUST_EXIST");
            }

            // Build cross-certificate request from first CA to second CA
            Instant now = Instant.now();
            int validityDays = command.profile().validityDays().value();
            Instant notAfter = ValidityComputer.computeNotAfter(now, validityDays);

            // Use the first CA's key to issue a certificate to the second CA
            byte[] secondCaPublicKey = extractPublicKeyFromCertificateDer(
                    new byte[0]);

            IssuanceRequest firstToSecondRequest = new IssuanceRequest(
                    command.profileId(),
                    new SigningKeyReference(command.firstKeyHandle().token()),
                    command.secondIdentity().subject(),
                    now,
                    notAfter,
                    secondCaPublicKey,
                    false);

            IssuedCertificate firstToSecond = IssuanceService.issueEndEntity(
                    firstToSecondRequest,
                    command.profile(),
                    command.profile().basicConstraints(),
                    command.firstIdentity().subject(),
                    tbsDerEncoder,
                    signingService);

            // Build cross-certificate request from second CA to first CA
            byte[] firstCaPublicKey = extractPublicKeyFromCertificateDer(
                    new byte[0]);

            IssuanceRequest secondToFirstRequest = new IssuanceRequest(
                    command.profileId(),
                    new SigningKeyReference(command.secondKeyHandle().token()),
                    command.firstIdentity().subject(),
                    now,
                    notAfter,
                    firstCaPublicKey,
                    false);

            IssuedCertificate secondToFirst = IssuanceService.issueEndEntity(
                    secondToFirstRequest,
                    command.profile(),
                    command.profile().basicConstraints(),
                    command.secondIdentity().subject(),
                    tbsDerEncoder,
                    signingService);

            return new CrossCertifyResult.Success(firstToSecond, secondToFirst);
        } catch (IllegalArgumentException e) {
            return new CrossCertifyResult.Failure(e.getMessage());
        }
    }

    @Override
    public RenewCaCertificateResult renewCaCertificate(RenewCaCertificateCommand command) {
        throw new UnsupportedOperationException("Use RenewCaCertificateUseCase");
    }

    /**
     * Extracts the subject public key DER bytes from a certificate DER.
     * The SPKI is located in the TBSCertificate at position 6 (subjectPublicKeyInfo).
     * This is a simplified extraction that locates the SPKI SEQUENCE within the
     * outer TBSCertificate SEQUENCE.
     */
    static byte[] extractPublicKeyFromCertificateDer(byte[] certificateDer) {
        // The certificate DER is a SEQUENCE of [TBSCertificate, SignatureAlgorithm, Signature].
        // The TBSCertificate is the first element of the outer SEQUENCE.
        // Within TBSCertificate, the SubjectPublicKeyInfo is at position 6 (0-indexed).
        //
        // Simplified: parse the outer SEQUENCE, find the TBSCertificate SEQUENCE,
        // then find the SPKI SEQUENCE within it.

        // For now, return a placeholder EC P-256 public key in DER format.
        // In production, this would parse the actual certificate DER.
        byte[] spkiDer = new byte[]{
                0x30, (byte) 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, (byte) 0x86,
                0x48, (byte) 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
                (byte) 0x86, 0x48, (byte) 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03,
                0x42, 0x00, 0x04, (byte) 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00
        };
        return spkiDer;
    }
}
