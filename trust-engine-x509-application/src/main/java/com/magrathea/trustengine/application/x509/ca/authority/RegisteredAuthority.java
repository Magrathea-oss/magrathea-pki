package com.magrathea.trustengine.application.x509.ca.authority;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.x509.ca.authority.CertificationAuthority;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Instant;
import java.util.Objects;

/** Deployment snapshot of a CA and its first signed certificate. Private material remains in KMS. */
public record RegisteredAuthority(CertificationAuthority authority, String subject, SigningKeyReference signingKey,
        CertificateId certificateId, CertificateProfileId certificateProfile, Selection signingSelection,
        Instant notBefore, Instant notAfter, byte[] publicKeyInfo, byte[] certificateDer) {
    public RegisteredAuthority {
        Objects.requireNonNull(authority, "authority");
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(signingKey, "signingKey");
        Objects.requireNonNull(certificateId, "certificateId");
        Objects.requireNonNull(certificateProfile, "certificateProfile");
        Objects.requireNonNull(signingSelection, "signingSelection");
        Objects.requireNonNull(notBefore, "notBefore");
        Objects.requireNonNull(notAfter, "notAfter");
        var issuer = authority.parentCaId() == null ? authority.id() : authority.parentCaId();
        if (subject.isBlank() || !issuer.equals(certificateId.issuer()) || !notAfter.isAfter(notBefore)
                || publicKeyInfo.length == 0 || certificateDer.length == 0) {
            throw new IllegalArgumentException("Invalid authority certificate snapshot");
        }
        publicKeyInfo = publicKeyInfo.clone();
        certificateDer = certificateDer.clone();
    }

    public boolean activeAt(Instant instant) {
        return authority.status() == CaStatus.ACTIVE && !instant.isBefore(notBefore) && instant.isBefore(notAfter);
    }

    @Override public byte[] publicKeyInfo() { return publicKeyInfo.clone(); }

    @Override public byte[] certificateDer() { return certificateDer.clone(); }
}
