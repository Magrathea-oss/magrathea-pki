package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceError;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * Use case that resolves the certificate profile, delegates encoding/signing to
 * {@link CertificateSigningCoordinator}, and DER-encodes the result through
 * {@link CertificateDerEncoder}.
 *
 * <p>The use case returns an {@link IssuedCertificateWithDer} wrapper that pairs the
 * domain {@link IssuedCertificate} with its DER-encoded byte array, so callers do
 * not need to DER-encode separately.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001 and REQ-X509-CERT-ISSUANCE-010.
 */
public final class CertificateIssuanceUseCase implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final CertificateSigningCoordinator signingCoordinator;
    private final CertificateDerEncoder certificateDerEncoder;

    public CertificateIssuanceUseCase(
            CertificateProfileRepositoryPort profileRepository,
            CertificateSigningCoordinator signingCoordinator,
            CertificateDerEncoder certificateDerEncoder) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.signingCoordinator = Objects.requireNonNull(signingCoordinator, "signingCoordinator must not be null");
        this.certificateDerEncoder = Objects.requireNonNull(certificateDerEncoder, "certificateDerEncoder must not be null");
    }

    @Override
    public Mono<IssuedCertificateWithDer> issue(CertificateIssuanceCommand request) {
        Objects.requireNonNull(request, "request must not be null");

        return resolveProfile(request.profileId()).flatMap(profile ->
                signingCoordinator.issueSelfIssuedRoot(request, profile)
                        .map(this::encode));
    }

    @Override
    public Mono<IssuedCertificateWithDer> issueIntermediate(
            CertificateIssuanceCommand request,
            BasicConstraints caConstraints,
            String caSubject) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(caConstraints, "caConstraints must not be null");
        Objects.requireNonNull(caSubject, "caSubject must not be null");

        return resolveProfile(request.profileId()).flatMap(profile -> {
            Optional<IssuanceError.PathLengthViolation> violation = IssuanceService.pathLengthViolation(
                    profile.basicConstraints().pathLength(), caConstraints);
            if (violation.isPresent()) {
                return Mono.error(new CertificateIssuanceRejectedException(violation.orElseThrow()));
            }
            return signingCoordinator.issue(request, profile, caSubject)
                    .map(this::encode);
        });
    }

    @Override
    public Mono<IssuedCertificateWithDer> issueEndEntity(
            CertificateIssuanceCommand request,
            BasicConstraints caConstraints,
            String caSubject) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(caConstraints, "caConstraints must not be null");
        Objects.requireNonNull(caSubject, "caSubject must not be null");

        return resolveProfile(request.profileId()).flatMap(profile ->
                signingCoordinator.issueEndEntity(request, profile, caConstraints, caSubject)
                        .map(this::encode));
    }

    private IssuedCertificateWithDer encode(SignedCertificate signed) {
        return new IssuedCertificateWithDer(
                signed.certificate(), certificateDerEncoder.encode(signed), signed.issuerSigningSelection());
    }

    private Mono<CertificateProfile> resolveProfile(CertificateProfileId profileId) {
        Objects.requireNonNull(profileId, "profileId must not be null");
        return profileRepository.findById(profileId)
                .switchIfEmpty(Mono.error(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + profileId.value())));
    }
}
