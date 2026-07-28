package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KmsKeyAlgorithm {
    RSA_2048("RSA_2048"),
    RSA_4096("RSA_4096"),
    EC_P256("EC_P256"),
    EC_P384("EC_P384"),
    EC_P521("EC_P521"),
    AES_256("AES_256");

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
