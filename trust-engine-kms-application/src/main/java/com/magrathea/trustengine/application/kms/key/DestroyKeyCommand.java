package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

public record DestroyKeyCommand(
        String authenticatedCallerIdentity,
        KeyHandle keyHandle,
        DestructionOperationId operationId) {
    public DestroyKeyCommand {
        Objects.requireNonNull(authenticatedCallerIdentity, "authenticatedCallerIdentity");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        if (authenticatedCallerIdentity.isBlank() || operationId.token().isBlank()) {
            throw new IllegalArgumentException("caller and destruction operation identities must not be blank");
        }
    }
}
