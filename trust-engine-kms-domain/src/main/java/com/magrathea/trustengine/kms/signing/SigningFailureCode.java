package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningFailureCode {
    SIGNING_PROVIDER_FAILURE("SIGNING_PROVIDER_FAILURE");

    private final String wireToken;

    SigningFailureCode(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SigningFailureCode> findByWireToken(String wireToken) {
        for (SigningFailureCode code : values()) {
            if (code.wireToken.equals(wireToken)) {
                return Optional.of(code);
            }
        }
        return Optional.empty();
    }
}
