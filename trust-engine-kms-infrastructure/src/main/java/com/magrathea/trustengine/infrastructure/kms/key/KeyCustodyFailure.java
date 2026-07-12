package com.magrathea.trustengine.infrastructure.kms.key;

public final class KeyCustodyFailure extends RuntimeException {
    public KeyCustodyFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
