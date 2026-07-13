package com.magrathea.trustengine.kms.key;

import java.util.Objects;

public record DestructionOperationId(String token) {
    public DestructionOperationId {
        Objects.requireNonNull(token, "token must not be null");
    }
}
