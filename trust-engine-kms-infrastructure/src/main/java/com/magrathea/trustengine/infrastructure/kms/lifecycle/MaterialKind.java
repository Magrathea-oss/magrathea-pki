package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import java.io.IOException;

enum MaterialKind {
    ASYMMETRIC_PKCS8("ASYMMETRIC_PKCS8", ".pk8"),
    RAW_AES_256("RAW_AES_256", ".aes256");

    private final String token;
    private final String suffix;

    MaterialKind(String token, String suffix) {
        this.token = token;
        this.suffix = suffix;
    }

    String token() {
        return token;
    }

    String suffix() {
        return suffix;
    }

    static MaterialKind fromExactAsciiToken(String token) throws IOException {
        for (MaterialKind kind : values()) {
            if (kind.token.equals(token)) {
                return kind;
            }
        }
        throw new IOException("Unknown schema-3 custody material kind");
    }
}
