package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
/** A newly authorized destruction operation targeted a permanently destroyed handle. */
public final class KeyAlreadyDestroyedException extends RuntimeException {
    private final KeyHandle keyHandle;

    public KeyAlreadyDestroyedException(KeyHandle keyHandle) {
        super("KeyHandle is already terminally destroyed: " + keyHandle.token());
        this.keyHandle = keyHandle;
    }

    public KeyHandle keyHandle() {
        return keyHandle;
    }
}
