package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
/** Typed client-access denial for a key whose lifecycle state forbids use. */
public final class KeyNotUsableException extends RuntimeException {
    private final KeyHandle keyHandle;
    private final KeyLifecycleState lifecycleState;

    public KeyNotUsableException(KeyHandle keyHandle, KeyLifecycleState lifecycleState) {
        super("Key " + keyHandle.token() + " is not usable in lifecycle state " + lifecycleState.wireToken());
        this.keyHandle = keyHandle;
        this.lifecycleState = lifecycleState;
    }

    public KeyHandle keyHandle() {
        return keyHandle;
    }

    public KeyLifecycleState lifecycleState() {
        return lifecycleState;
    }
}
