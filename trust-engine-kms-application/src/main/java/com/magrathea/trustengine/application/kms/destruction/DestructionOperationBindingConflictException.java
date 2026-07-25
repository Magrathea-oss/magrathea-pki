package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** A stable destruction operation is already bound to another request identity. */
public class DestructionOperationBindingConflictException extends RuntimeException {
    private final DestructionOperationId operationId;
    private final KeyHandle requestedKeyHandle;

    public DestructionOperationBindingConflictException(
            DestructionOperationId operationId, KeyHandle requestedKeyHandle, String message) {
        super(message);
        this.operationId = operationId;
        this.requestedKeyHandle = requestedKeyHandle;
    }

    public DestructionOperationId operationId() {
        return operationId;
    }

    public KeyHandle requestedKeyHandle() {
        return requestedKeyHandle;
    }
}
