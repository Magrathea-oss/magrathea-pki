package com.magrathea.trustengine.kms.encryption;

public enum KmsEncryptionScheme {
    AES_256_GCM("AES_256_GCM");

    private final String wireToken;

    KmsEncryptionScheme(String wireToken) {
        this.wireToken = wireToken;
    }

    public String wireToken() {
        return wireToken;
    }

    public static KmsEncryptionScheme fromWireToken(String wireToken) {
        for (KmsEncryptionScheme scheme : values()) {
            if (scheme.wireToken.equals(wireToken)) {
                return scheme;
            }
        }
        throw new InvalidKmsEncryptionSchemeException();
    }
}
