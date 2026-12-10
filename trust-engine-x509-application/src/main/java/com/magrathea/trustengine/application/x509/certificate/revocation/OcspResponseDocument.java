package com.magrathea.trustengine.application.x509.certificate.revocation;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import java.time.Instant;
import java.util.Objects;

/** Application-facing OCSP result carrying the semantic status and encoded DER document. */
public record OcspResponseDocument(CertificateStatus certificateStatus, Instant producedAt, byte[] derBytes,
        Selection signingSelection) {

    public OcspResponseDocument {
        Objects.requireNonNull(certificateStatus, "certificateStatus must not be null");
        Objects.requireNonNull(producedAt, "producedAt must not be null");
        Objects.requireNonNull(signingSelection, "signingSelection");
        derBytes = Objects.requireNonNull(derBytes, "derBytes must not be null").clone();
        if (derBytes.length == 0) {
            throw new IllegalArgumentException("derBytes must not be empty");
        }
    }

    @Override
    public byte[] derBytes() {
        return derBytes.clone();
    }
}
