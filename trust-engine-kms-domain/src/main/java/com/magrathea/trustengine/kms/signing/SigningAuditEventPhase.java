package com.magrathea.trustengine.kms.signing;

import java.util.Optional;

public enum SigningAuditEventPhase {
    INTENT("INTENT"),
    TERMINAL("TERMINAL");

    private final String wireToken;

    SigningAuditEventPhase(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<SigningAuditEventPhase> findByWireToken(String wireToken) {
        for (SigningAuditEventPhase phase : values()) {
            if (phase.wireToken.equals(wireToken)) {
                return Optional.of(phase);
            }
        }
        return Optional.empty();
    }
}
