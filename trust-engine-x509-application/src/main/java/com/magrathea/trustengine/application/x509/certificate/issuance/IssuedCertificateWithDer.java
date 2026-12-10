package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.issuance.IssuedCertificate;
import java.util.Objects;

/**
 * Application-level wrapper that pairs the domain {@link IssuedCertificate}
 * record with its DER-encoded byte array produced by {@link CertificateDerEncoder}.
 *
 * <p>The domain record no longer contains the DER bytes; DER encoding is an
 * infrastructure concern delegated to an outbound adapter.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-ISSUANCE-001.
 */
public record IssuedCertificateWithDer(
        IssuedCertificate certificate,
        byte[] certificateDer,
        Selection issuerSigningSelection) {

    public IssuedCertificateWithDer {
        Objects.requireNonNull(certificate, "certificate must not be null");
        Objects.requireNonNull(issuerSigningSelection, "issuerSigningSelection");
        Objects.requireNonNull(certificateDer, "certificateDer must not be null");
        if (certificateDer.length == 0) {
            throw new IllegalArgumentException("certificateDer must not be empty");
        }
        certificateDer = certificateDer.clone();
    }

    public IssuerSigningProfile issuerSigningProfile() {
        return issuerSigningSelection.profile();
    }

    @Override
    public byte[] certificateDer() {
        return certificateDer.clone();
    }
}
