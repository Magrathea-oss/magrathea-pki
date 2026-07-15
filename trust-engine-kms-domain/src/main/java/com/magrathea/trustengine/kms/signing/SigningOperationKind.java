package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningOperationKind {
    SIGN_CONTENT("SIGN_CONTENT"),
    SIGN_PREHASHED("SIGN_PREHASHED");

    private final String wireToken;

    private SigningOperationKind(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SigningOperationKind> findByWireToken(String wireToken) {
        for (SigningOperationKind kind : values()) {
            if (kind.wireToken.equals(wireToken)) {
                return Optional.of(kind);
            }
        }
        return Optional.empty();
    }
}
