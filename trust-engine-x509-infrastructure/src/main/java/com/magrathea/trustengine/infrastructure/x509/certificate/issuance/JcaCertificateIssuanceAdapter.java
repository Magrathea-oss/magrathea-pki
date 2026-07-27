package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceService;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import com.magrathea.trustengine.x509.certificate.issuance.SigningService;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import java.util.Objects;

/**
 * Infrastructure adapter that implements certificate issuance by delegating to the
 * domain {@link IssuanceService} for DER building and using {@link SigningService}
 * for cryptographic signing.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class JcaCertificateIssuanceAdapter implements CertificateIssuancePort {
    private final CertificateProfileRepositoryPort profileRepository;
    private final SigningService signingService;

    public JcaCertificateIssuanceAdapter(
            CertificateProfileRepositoryPort profileRepository,
            SigningService signingService) {
        this.profileRepository = Objects.requireNonNull(profileRepository, "profileRepository must not be null");
        this.signingService = Objects.requireNonNull(signingService, "signingService must not be null");
    }

    @Override
    public IssuedCertificate issue(IssuanceRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        CertificateProfile profile = profileRepository.findById(request.profileId())
                .orElseThrow(() -> new IllegalArgumentException(
                        "Certificate profile not found: " + request.profileId().value()));

        return IssuanceService.selfIssueRoot(request, profile, signingService);
    }
}
