package com.magrathea.trustengine.application.x509.certificate.issuance;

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
 * Use case that orchestrates certificate issuance by resolving the certificate
 * profile, delegating signing to the domain {@link IssuanceService}, and DER-encoding
 * the issued certificate through {@link CertificateDerEncoder}.
 *
 * <p>The use case returns an {@link IssuedCertificateWithDer} wrapper that pairs the
 * domain {@link IssuedCertificate} with its DER-encoded byte array, so callers do
 * not need to DER-encode separately.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class CertificateIssuanceUseCase implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final TbsDerEncoder tbsDerEncoder;
    private final SigningService signingService;
    private final CertificateDerEncoder certificateDerEncoder;

    public CertificateIssuanceUseCase(
            CertificateProfileRepositoryPort profileRepository,
            TbsDerEncoder tbsDerEncoder,
            SigningService signingService,
            CertificateDerEncoder certificateDerEncoder) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.tbsDerEncoder = Objects.requireNonNull(tbsDerEncoder, "tbsDerEncoder must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
        this.certificateDerEncoder = Objects.requireNonNull(certificateDerEncoder, "certificateDerEncoder must not be null");
    }

    @Override
    public IssuedCertificateWithDer issue(IssuanceRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        IssuedCertificate issued = IssuanceService.selfIssueRoot(request, profile, tbsDerEncoder, signingService);
        byte[] der = certificateDerEncoder.encode(request, profile, issued);
        return new IssuedCertificateWithDer(issued, der);
    }

    @Override
    public IssuedCertificateWithDer issueIntermediate(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject) {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(caConstraints, "caConstraints must not be null");
        Objects.requireNonNull(caSubject, "caSubject must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        IssuedCertificate issued = IssuanceService.issueIntermediate(
                request, profile, caConstraints, caSubject, tbsDerEncoder, signingService);
        byte[] der = certificateDerEncoder.encode(request, profile, issued);
        return new IssuedCertificateWithDer(issued, der);
    }

    @Override
    public IssuedCertificateWithDer issueEndEntity(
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

        IssuedCertificate issued = IssuanceService.issueEndEntity(
                request, profile, caConstraints, caSubject, tbsDerEncoder, signingService);
        byte[] der = certificateDerEncoder.encode(request, profile, issued);
        return new IssuedCertificateWithDer(issued, der);
    }

    private CertificateProfile resolveProfile(CertificateProfileId profileId) {
        Objects.requireNonNull(profileId, "profileId must not be null");
        return profileRepository.findById(profileId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + profileId.value()));
    }
}
