package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KmsKeyAlgorithm {
    RSA_2048("RSA_2048"),
    RSA_4096("RSA_4096"),
    EC_P256("EC_P256"),
    EC_P384("EC_P384"),
    EC_P521("EC_P521"),
    AES_256("AES_256"),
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
    SLH_DSA_SHAKE_256F("SLH_DSA_SHAKE_256F"),
    ML_KEM_512("ML_KEM_512"),
    ML_KEM_768("ML_KEM_768"),
    ML_KEM_1024("ML_KEM_1024");

    private final String wireToken;

    KmsKeyAlgorithm(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<KmsKeyAlgorithm> findByWireToken(String wireToken) {
        for (KmsKeyAlgorithm algorithm : values()) {
            if (algorithm.wireToken.equals(wireToken)) {
                return Optional.of(algorithm);
            }
        }
        return Optional.empty();
    }
}
