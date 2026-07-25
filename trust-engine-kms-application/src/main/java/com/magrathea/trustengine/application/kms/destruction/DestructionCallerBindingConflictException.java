package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** A replay caller does not match the original authenticated and authorized caller. */
public final class DestructionCallerBindingConflictException
        extends DestructionOperationBindingConflictException {
    private final String requestedCallerIdentity;

    public DestructionCallerBindingConflictException(
            DestructionOperationId operationId,
            KeyHandle requestedKeyHandle,
            String requestedCallerIdentity) {
        super(
                operationId,
                requestedKeyHandle,
                "Destruction operation is bound to another caller identity");
        this.requestedCallerIdentity = requestedCallerIdentity;
    }

    public String requestedCallerIdentity() {
        return requestedCallerIdentity;
    }
}
