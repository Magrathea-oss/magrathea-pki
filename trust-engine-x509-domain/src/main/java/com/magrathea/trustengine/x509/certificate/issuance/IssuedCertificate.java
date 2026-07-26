package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

public record IssuedCertificate(
        byte[] certificateDer,
        CertificateProfileId profileId,
        KeyHandle caKeyHandle,
        String subject,
        String issuer,
        byte[] signature) {
}
