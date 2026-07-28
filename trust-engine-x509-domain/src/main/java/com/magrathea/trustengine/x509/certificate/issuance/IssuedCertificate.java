package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;

public record IssuedCertificate(
        byte[] certificateDer,
        CertificateProfileId profileId,
        KeyHandle caKeyHandle,
        String subject,
        String issuer,
        byte[] signature,
        BasicConstraints basicConstraints,
        Instant notBefore,
        Instant notAfter) {

    public IssuedCertificate {
        if (basicConstraints == null) {
            throw new IllegalArgumentException("basicConstraints must not be null");
        }
        if (notBefore == null) {
            throw new IllegalArgumentException("notBefore must not be null");
        }
        if (notAfter == null) {
            throw new IllegalArgumentException("notAfter must not be null");
        }
    }
}
