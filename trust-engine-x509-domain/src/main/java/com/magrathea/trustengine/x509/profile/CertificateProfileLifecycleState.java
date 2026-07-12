package com.magrathea.trustengine.x509.profile;

import java.util.Optional;

public enum CertificateProfileLifecycleState {
    draft("draft"),
    active("active"),
    deprecated("deprecated"),
    revoked("revoked"),
    archived("archived");

    private final String wireToken;

    private CertificateProfileLifecycleState(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<CertificateProfileLifecycleState> findByWireToken(String wireToken) {
        for (CertificateProfileLifecycleState state : values()) {
            if (state.wireToken.equals(wireToken)) {
                return Optional.of(state);
            }
        }
        return Optional.empty();
    }
}
