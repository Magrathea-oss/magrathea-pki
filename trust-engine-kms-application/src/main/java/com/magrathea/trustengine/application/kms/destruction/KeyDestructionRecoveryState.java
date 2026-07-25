package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
/** Stable non-secret operation data recovered from durable destruction lifecycle records. */
public record KeyDestructionRecoveryState(
        KeyHandle keyHandle,
        DestructionOperationId operationId,
        String originalCallerIdentity,
        Instant requestedAt,
        Optional<KeyDestructionTombstone> tombstone) {
    public KeyDestructionRecoveryState {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(originalCallerIdentity, "originalCallerIdentity");
        Objects.requireNonNull(requestedAt, "requestedAt");
        Objects.requireNonNull(tombstone, "tombstone");
        if (originalCallerIdentity.isBlank()) {
            throw new IllegalArgumentException("original caller identity must not be blank");
        }
    }
}
