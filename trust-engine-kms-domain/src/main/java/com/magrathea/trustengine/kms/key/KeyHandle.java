package com.magrathea.trustengine.kms.key;

import java.util.Objects;

public record KeyHandle(String token) {
    public KeyHandle {
        Objects.requireNonNull(token, "token must not be null");
    }
}
