package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;

public record IssuanceRequest(
        CertificateProfileId profileId,
        KeyHandle caKeyHandle,
        String subject,
        Instant notBefore,
        Instant notAfter,
        byte[] subjectPublicKey,
        boolean selfIssued) {
}
