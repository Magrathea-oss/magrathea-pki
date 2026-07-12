package com.magrathea.trustengine.kms.key;

import java.util.Optional;

public enum KeyOrigin {
    GENERATED("GENERATED");

    private final String wireToken;

    private KeyOrigin(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<KeyOrigin> findByWireToken(String wireToken) {
        for (KeyOrigin origin : values()) {
            if (origin.wireToken.equals(wireToken)) {
                return Optional.of(origin);
            }
        }
        return Optional.empty();
    }
}
