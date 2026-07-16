package com.magrathea.trustengine.kms.key;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

public record KeyHandle(String token) {
    private static final int MAX_TOKEN_UTF8_BYTES = 255;

    public KeyHandle {
        Objects.requireNonNull(token, "token must not be null");
        if (token.getBytes(StandardCharsets.UTF_8).length > MAX_TOKEN_UTF8_BYTES) {
            throw new InvalidKeyHandleException();
        }
    }
}
