package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateDerEncoder;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuedCertificateWithDer;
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
 * Infrastructure adapter that implements certificate issuance by delegating to the
 * domain {@link IssuanceService} for certificate building, {@link SigningService}
 * for cryptographic signing, and {@link CertificateDerEncoder} for DER encoding.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class JcaCertificateIssuanceAdapter implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final SigningService signingService;
    private final CertificateDerEncoder derEncoder;

    public JcaCertificateIssuanceAdapter(
            CertificateProfileRepositoryPort profileRepository,
            SigningService signingService,
            CertificateDerEncoder derEncoder) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
        this.derEncoder = Objects.requireNonNull(derEncoder, "derEncoder must not be null");
    }

    @Override
    public IssuedCertificateWithDer issue(IssuanceRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        CertificateProfile profile = resolveProfile(request.profileId());

        IssuedCertificate certificate = IssuanceService.selfIssueRoot(request, profile, signingService);
        byte[] certificateDer = derEncoder.encode(request, profile, certificate);
        return new IssuedCertificateWithDer(certificate, certificateDer);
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

        // Validate pathLength constraint
        int requestedPathLength = profile.basicConstraints().pathLength();
        int caPathLength = caConstraints.pathLength();
        IssuanceService.validatePathLength(requestedPathLength, caPathLength)
                .ifPresent(error -> {
                    throw new IllegalArgumentException(
                            error.toString() + ": requested " + requestedPathLength
                                    + " exceeds CA pathLength " + caPathLength);
                });

        IssuedCertificate certificate = IssuanceService.issueIntermediate(
                request, profile, caConstraints, caSubject, signingService);
        byte[] certificateDer = derEncoder.encode(request, profile, certificate);
        return new IssuedCertificateWithDer(certificate, certificateDer);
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

        IssuedCertificate certificate = IssuanceService.issueEndEntity(
                request, profile, caConstraints, caSubject, signingService);
        byte[] certificateDer = derEncoder.encode(request, profile, certificate);
        return new IssuedCertificateWithDer(certificate, certificateDer);
    }

    private CertificateProfile resolveProfile(CertificateProfileId profileId) {
        Objects.requireNonNull(profileId, "profileId must not be null");
        return profileRepository.findById(profileId)
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + profileId.value()));
    }
}
