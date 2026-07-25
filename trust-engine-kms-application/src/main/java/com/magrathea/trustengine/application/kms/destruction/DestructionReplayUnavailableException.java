package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
/** Durable replay evidence is absent or lacks a complete safe binding. */
public final class DestructionReplayUnavailableException extends RuntimeException {
    private final DestructionOperationId operationId;

    public DestructionReplayUnavailableException(
            DestructionOperationId operationId, String reason) {
        super(reason);
        this.operationId = operationId;
    }

    public DestructionOperationId operationId() {
        return operationId;
    }
}
