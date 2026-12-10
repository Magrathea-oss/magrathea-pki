package com.magrathea.trustengine.x509.profile;

import java.util.Optional;

public enum SubjectPublicKeyProfile {
    EC_P256("EC_P256"),
    RSA_3072("RSA_3072"),
    ML_DSA_44("ML_DSA_44"),
    ML_DSA_65("ML_DSA_65"),
    ML_DSA_87("ML_DSA_87"),
    SLH_DSA_SHA2_128S("SLH_DSA_SHA2_128S"),
    SLH_DSA_SHA2_128F("SLH_DSA_SHA2_128F"),
    SLH_DSA_SHA2_192S("SLH_DSA_SHA2_192S"),
    SLH_DSA_SHA2_192F("SLH_DSA_SHA2_192F"),
    SLH_DSA_SHA2_256S("SLH_DSA_SHA2_256S"),
    SLH_DSA_SHA2_256F("SLH_DSA_SHA2_256F"),
    SLH_DSA_SHAKE_128S("SLH_DSA_SHAKE_128S"),
    SLH_DSA_SHAKE_128F("SLH_DSA_SHAKE_128F"),
    SLH_DSA_SHAKE_192S("SLH_DSA_SHAKE_192S"),
    SLH_DSA_SHAKE_192F("SLH_DSA_SHAKE_192F"),
    SLH_DSA_SHAKE_256S("SLH_DSA_SHAKE_256S"),
    SLH_DSA_SHAKE_256F("SLH_DSA_SHAKE_256F");

    private final String wireToken;

    SubjectPublicKeyProfile(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SubjectPublicKeyProfile> findByWireToken(String wireToken) {
        for (SubjectPublicKeyProfile algorithm : values()) {
            if (algorithm.wireToken.equals(wireToken)) {
                return Optional.of(algorithm);
            }
        }
        return Optional.empty();
    }
}
