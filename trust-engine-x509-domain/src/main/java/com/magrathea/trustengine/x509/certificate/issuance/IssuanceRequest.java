package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;

public record IssuanceRequest(
        CertificateProfileId profileId,
        SigningKeyReference caKeyReference,
        String subject,
        Instant notBefore,
        Instant notAfter,
        byte[] subjectPublicKey,
        boolean selfIssued) {
}
