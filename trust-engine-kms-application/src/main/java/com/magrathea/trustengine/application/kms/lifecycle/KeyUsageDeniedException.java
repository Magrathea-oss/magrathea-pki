package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
/** Typed denial for a cryptographic operation absent from a key's effective allowed usages. */
public final class KeyUsageDeniedException extends RuntimeException {
    private final KeyHandle keyHandle;
    private final KmsKeyUsage requiredUsage;

    public KeyUsageDeniedException(KeyHandle keyHandle, KmsKeyUsage requiredUsage) {
        super("Key " + keyHandle.token() + " does not permit required usage " + requiredUsage);
        this.keyHandle = keyHandle;
        this.requiredUsage = requiredUsage;
    }

    public KeyHandle keyHandle() {
        return keyHandle;
    }

    public KmsKeyUsage requiredUsage() {
        return requiredUsage;
    }
}
