package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KmsKeyUsage {
    SIGN("SIGN"),
    VERIFY_SIGNATURE("VERIFY_SIGNATURE"),
    ENCRYPT("ENCRYPT"),
    DECRYPT("DECRYPT"),
    ENCAPSULATE("ENCAPSULATE"),
    DECAPSULATE("DECAPSULATE");

    private final String wireToken;

    KmsKeyUsage(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<KmsKeyUsage> findByWireToken(String wireToken) {
        for (KmsKeyUsage usage : values()) {
            if (usage.wireToken.equals(wireToken)) {
                return Optional.of(usage);
            }
        }
        return Optional.empty();
    }
}
