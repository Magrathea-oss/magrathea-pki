package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.time.Instant;

public record IssuedCertificate(
        CertificateProfileId profileId,
        SigningKeyReference caKeyReference,
        String subject,
        String issuer,
        TbsCertificateStruct tbsStruct,
        byte[] signature,
        BasicConstraints basicConstraints,
        Instant notBefore,
        Instant notAfter) {

    public IssuedCertificate {
        if (tbsStruct == null) {
            throw new IllegalArgumentException("tbsStruct must not be null");
        }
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
