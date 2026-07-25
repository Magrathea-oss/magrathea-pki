package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
public final class KeyUseAdmissionClosedException extends RuntimeException {
    private final KeyHandle keyHandle;

    public KeyUseAdmissionClosedException(KeyHandle keyHandle) {
        super("Cryptographic-use admission is closed for key handle " + keyHandle.token());
        this.keyHandle = keyHandle;
    }

    public KeyHandle keyHandle() {
        return keyHandle;
    }
}
