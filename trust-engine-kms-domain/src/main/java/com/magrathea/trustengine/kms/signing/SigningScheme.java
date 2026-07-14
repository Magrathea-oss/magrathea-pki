package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningScheme {
    SHA_256_WITH_ECDSA("SHA_256_WITH_ECDSA");

    private final String wireToken;

    SigningScheme(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SigningScheme> findByWireToken(String wireToken) {
        for (SigningScheme scheme : values()) {
            if (scheme.wireToken.equals(wireToken)) {
                return Optional.of(scheme);
            }
        }
        return Optional.empty();
    }
}
