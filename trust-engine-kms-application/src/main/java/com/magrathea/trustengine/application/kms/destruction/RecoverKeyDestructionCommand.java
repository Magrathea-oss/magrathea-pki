package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;
/** Authorized command bound to one already established destruction operation. */
public record RecoverKeyDestructionCommand(
        String authenticatedRecoveryCallerIdentity,
        KeyHandle keyHandle,
        DestructionOperationId operationId) {
    public RecoverKeyDestructionCommand {
        Objects.requireNonNull(authenticatedRecoveryCallerIdentity, "authenticatedRecoveryCallerIdentity");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        if (authenticatedRecoveryCallerIdentity.isBlank()) {
            throw new IllegalArgumentException("recovery caller identity must not be blank");
        }
    }
}
