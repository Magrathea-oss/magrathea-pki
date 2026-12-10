package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Instant;

/** Application command containing protocol input and authority references for one issuance request. */
public record CertificateIssuanceCommand(
        CertificateProfileId profileId,
        SigningKeyReference caKeyReference,
        String subject,
        Instant notBefore,
        Instant notAfter,
        byte[] subjectPublicKey,
        boolean selfIssued) {
    public CertificateIssuanceCommand {
        subjectPublicKey = subjectPublicKey == null ? null : subjectPublicKey.clone();
    }

    @Override
    public byte[] subjectPublicKey() {
        return subjectPublicKey == null ? null : subjectPublicKey.clone();
    }
}
