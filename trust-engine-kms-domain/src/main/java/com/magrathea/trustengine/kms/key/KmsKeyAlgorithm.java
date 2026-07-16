package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KmsKeyAlgorithm {
    EC_P256("EC_P256"),
    AES_256("AES_256");

    private final String wireToken;

    private KmsKeyAlgorithm(String wireToken) {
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
