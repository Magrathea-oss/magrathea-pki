package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;
public record DestroyKeyCommand(
        String authenticatedCallerIdentity,
        KeyHandle keyHandle,
        DestructionOperationId operationId,
        String networkRequestId) {
    public DestroyKeyCommand {
        Objects.requireNonNull(authenticatedCallerIdentity, "authenticatedCallerIdentity");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(networkRequestId, "networkRequestId");
        if (authenticatedCallerIdentity.isBlank()
                || operationId.token().isBlank()
                || networkRequestId.isBlank()) {
            throw new IllegalArgumentException(
                    "caller, destruction operation, and network request identities must not be blank");
        }
    }

    public DestroyKeyCommand(
            String authenticatedCallerIdentity,
            KeyHandle keyHandle,
            DestructionOperationId operationId) {
        this(
                authenticatedCallerIdentity,
                keyHandle,
                operationId,
                "internal-" + operationId.token());
    }
}
