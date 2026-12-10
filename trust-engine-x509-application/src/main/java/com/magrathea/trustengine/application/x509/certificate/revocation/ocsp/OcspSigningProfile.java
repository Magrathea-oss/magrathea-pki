package com.magrathea.trustengine.application.x509.certificate.revocation.ocsp;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import java.util.Objects;

/** Immutable admitted profile for a delegated OCSP responder, including the CertID digest. */
public record OcspSigningProfile(IssuerSigningProfile signingProfile, CertificateIdDigest certificateIdDigest) {
    public OcspSigningProfile {
        Objects.requireNonNull(signingProfile, "signingProfile");
        Objects.requireNonNull(certificateIdDigest, "certificateIdDigest");
    }

    public enum CertificateIdDigest {
        SHA_1,
        SHA_256
    }
}
