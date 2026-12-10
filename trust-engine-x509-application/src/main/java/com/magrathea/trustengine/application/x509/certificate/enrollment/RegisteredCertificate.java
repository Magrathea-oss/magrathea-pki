package com.magrathea.trustengine.application.x509.certificate.enrollment;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.util.Objects;

/** Committed leaf certificate and the exact profile decisions used to issue it. */
public record RegisteredCertificate(CertificateId id, CertificateProfileId certificateProfile,
        String csrProofRevision, Selection signingSelection, byte[] certificateDer) {
    public RegisteredCertificate {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(certificateProfile, "certificateProfile");
        Objects.requireNonNull(signingSelection, "signingSelection");
        if (csrProofRevision == null || !csrProofRevision.matches("sha256:[0-9a-f]{64}")
                || certificateDer.length == 0) {
            throw new IllegalArgumentException("Invalid issued certificate snapshot");
        }
        certificateDer = certificateDer.clone();
    }

    @Override
    public byte[] certificateDer() {
        return certificateDer.clone();
    }
}
