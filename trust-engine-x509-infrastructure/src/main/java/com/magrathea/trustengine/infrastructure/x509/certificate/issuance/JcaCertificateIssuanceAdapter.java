package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuancePort;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateIssuanceUseCase;
import com.magrathea.trustengine.application.x509.certificate.issuance.IssuedCertificateWithDer;
import com.magrathea.trustengine.x509.certificate.issuance.IssuanceRequest;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import java.util.Objects;

/**
 * Thin infrastructure adapter that implements certificate issuance by delegating
 * all orchestration to the application {@link CertificateIssuanceUseCase}.
 *
 * <p>The adapter performs no domain rules, profile resolution, or DER encoding;
 * it only forwards each inbound call to the corresponding use-case method and
 * returns the application {@link IssuedCertificateWithDer} wrapper.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public final class JcaCertificateIssuanceAdapter implements CertificateIssuancePort {
    private final CertificateIssuanceUseCase certificateIssuanceUseCase;

    public JcaCertificateIssuanceAdapter(CertificateIssuanceUseCase certificateIssuanceUseCase) {
        this.certificateIssuanceUseCase =
                Objects.requireNonNull(certificateIssuanceUseCase, "certificateIssuanceUseCase must not be null");
    }

    @Override
    public IssuedCertificateWithDer issue(IssuanceRequest request) {
        return certificateIssuanceUseCase.issue(request);
    }

    @Override
    public IssuedCertificateWithDer issueIntermediate(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject) {
        return certificateIssuanceUseCase.issueIntermediate(request, caConstraints, caSubject);
    }

    @Override
    public IssuedCertificateWithDer issueEndEntity(
            IssuanceRequest request,
            BasicConstraints caConstraints,
            String caSubject) {
        return certificateIssuanceUseCase.issueEndEntity(request, caConstraints, caSubject);
    }
}
