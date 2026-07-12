package com.magrathea.trustengine.x509.profile;

import java.util.Optional;

public enum ExtendedKeyUsage {
    serverAuth("serverAuth"),
    clientAuth("clientAuth"),
    codeSigning("codeSigning"),
    emailProtection("emailProtection"),
    timeStamping("timeStamping"),
    ocspSigning("ocspSigning"),
    anyExtendedKeyUsage("anyExtendedKeyUsage");

    private final String wireToken;

    private ExtendedKeyUsage(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<ExtendedKeyUsage> findByWireToken(String wireToken) {
        for (ExtendedKeyUsage usage : values()) {
            if (usage.wireToken.equals(wireToken)) {
                return Optional.of(usage);
            }
        }
        return Optional.empty();
    }
}
