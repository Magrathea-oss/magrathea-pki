package com.magrathea.trustengine.application.x509.certificate.issuance.profile;

import java.util.Arrays;

/** Stable PKI protocol vocabulary for signature suites that can be used by an issuing CA. */
public enum IssuerSignatureSuite {
    ECDSA_WITH_SHA256("SHA-256-with-ECDSA"),
    ML_DSA_44("ML-DSA-44"),
    ML_DSA_65("ML-DSA-65"),
    ML_DSA_87("ML-DSA-87"),
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s"),
    SLH_DSA_SHA2_128F("SLH-DSA-SHA2-128f"),
    SLH_DSA_SHA2_192S("SLH-DSA-SHA2-192s"),
    SLH_DSA_SHA2_192F("SLH-DSA-SHA2-192f"),
    SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256s"),
    SLH_DSA_SHA2_256F("SLH-DSA-SHA2-256f"),
    SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128s"),
    SLH_DSA_SHAKE_128F("SLH-DSA-SHAKE-128f"),
    SLH_DSA_SHAKE_192S("SLH-DSA-SHAKE-192s"),
    SLH_DSA_SHAKE_192F("SLH-DSA-SHAKE-192f"),
    SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256s"),
    SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256f");

    private final String wireToken;

    IssuerSignatureSuite(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static IssuerSignatureSuite fromWireToken(String token) {
        return Arrays.stream(values()).filter(suite -> suite.wireToken.equals(token)).findFirst()
                .orElseThrow(() -> new IssuerSigningProfileException(
                        IssuerSigningProfileException.Reason.UNKNOWN_SUITE));
    }
}
