package com.magrathea.trustengine.infrastructure.kms.custody;

public final class KeyCustodyFailure extends RuntimeException {
    public KeyCustodyFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
