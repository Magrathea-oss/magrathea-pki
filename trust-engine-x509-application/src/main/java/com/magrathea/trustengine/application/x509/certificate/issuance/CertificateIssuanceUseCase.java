package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Use case that orchestrates certificate issuance by resolving the certificate
 * profile and delegating signing to the domain {@link IssuanceService}.
 *
 * <p>Callers that need DER encoding use {@link CertificateDerEncoder} separately.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class CertificateIssuanceUseCase implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final SigningService signingService;

    public CertificateIssuanceUseCase(
            CertificateProfileRepositoryPort profileRepository,
            SigningService signingService) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
    }

    @Override
    public IssuedCertificate issue(IssuanceRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        return IssuanceService.selfIssueRoot(request, profile, signingService);
    }

    @Override
    public IssuedCertificate issueIntermediate(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(caConstraints, "caConstraints must not be null");
        Objects.requireNonNull(caSubject, "caSubject must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        // Validate pathLength constraint
        int requestedPathLength = profile.basicConstraints().pathLength();
        int caPathLength = caConstraints.pathLength();
        IssuanceService.validatePathLength(requestedPathLength, caPathLength)
                .ifPresent(error -> {
                    throw new IllegalArgumentException(
                            error.toString() + ": requested " + requestedPathLength
                                    + " exceeds CA pathLength " + caPathLength);
                });

        return IssuanceService.issueIntermediate(
                request, profile, caConstraints, caSubject, signingService);
    }

    @Override
    public IssuedCertificate issueEndEntity(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(caConstraints, "caConstraints must not be null");
        Objects.requireNonNull(caSubject, "caSubject must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        // CA must have CA:TRUE to issue end-entity certificates
        if (!caConstraints.ca()) {
            throw new IllegalArgumentException(
                    "Issuing CA must have CA:TRUE basic constraint");
        }

        return IssuanceService.issueEndEntity(
                request, profile, caConstraints, caSubject, signingService);
    }

    private CertificateProfile resolveProfile(CertificateProfileId profileId) {
        Objects.requireNonNull(profileId, "profileId must not be null");
        return profileRepository.findById(profileId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + profileId.value()));
    }
}
