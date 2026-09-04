package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/**
 * Infrastructure adapter that implements certificate issuance by delegating to the
 * domain {@link IssuanceService} for certificate building and {@link SigningService}
 * for cryptographic signing.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class JcaCertificateIssuanceAdapter implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final TbsDerEncoder tbsDerEncoder;
    private final SigningService signingService;

    public JcaCertificateIssuanceAdapter(
            CertificateProfileRepositoryPort profileRepository,
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.tbsDerEncoder = Objects.requireNonNull(tbsDerEncoder, "tbsDerEncoder must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
    }

    @Override
    public IssuedCertificate issue(IssuanceRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        return IssuanceService.selfIssueRoot(request, profile, tbsDerEncoder, signingService);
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

        return IssuanceService.issueIntermediate(
                request, profile, caConstraints, caSubject, tbsDerEncoder, signingService);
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
                request, profile, caConstraints, caSubject, tbsDerEncoder, signingService);
    }

    private CertificateProfile resolveProfile(CertificateProfileId profileId) {
        Objects.requireNonNull(profileId, "profileId must not be null");
        return profileRepository.findById(profileId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + profileId.value()));
    }
}
