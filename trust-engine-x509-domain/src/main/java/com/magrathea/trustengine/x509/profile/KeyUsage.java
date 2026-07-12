package com.magrathea.trustengine.x509.profile;

import java.util.Optional;

public enum KeyUsage {
    digitalSignature("digitalSignature"),
    contentCommitment("contentCommitment"),
    keyEncipherment("keyEncipherment"),
    dataEncipherment("dataEncipherment"),
    keyAgreement("keyAgreement"),
    keyCertSign("keyCertSign"),
    cRLSign("cRLSign"),
    encipherOnly("encipherOnly"),
    decipherOnly("decipherOnly");

    private final String wireToken;

    private KeyUsage(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static Optional<KeyUsage> findByWireToken(String wireToken) {
        for (KeyUsage usage : values()) {
            if (usage.wireToken.equals(wireToken)) {
                return Optional.of(usage);
            }
        }
        return Optional.empty();
    }
}
