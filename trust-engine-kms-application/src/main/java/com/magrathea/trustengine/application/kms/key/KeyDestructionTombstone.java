package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.time.Instant;
import java.util.Objects;

/** Durable non-secret terminal identity retained after provider-scoped material destruction. */
public record KeyDestructionTombstone(
        KeyHandle keyHandle,
        DestructionOperationId operationId,
        String callerIdentity,
        Instant requestedAt,
        Instant completedAt,
        KeyLifecycleState priorState,
        KeyMetadata metadata,
        String providerIdentity,
        String assuranceScope) {
    public KeyDestructionTombstone {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(requestedAt, "requestedAt");
        Objects.requireNonNull(completedAt, "completedAt");
        Objects.requireNonNull(priorState, "priorState");
        Objects.requireNonNull(metadata, "metadata");
        Objects.requireNonNull(providerIdentity, "providerIdentity");
        Objects.requireNonNull(assuranceScope, "assuranceScope");
        if (callerIdentity.isBlank() || providerIdentity.isBlank() || assuranceScope.isBlank()) {
            throw new IllegalArgumentException("tombstone identities and assurance scope must not be blank");
        }
        if (completedAt.isBefore(requestedAt)) {
            throw new IllegalArgumentException("tombstone completion must not precede its request");
        }
        if (priorState != KeyLifecycleState.ENABLED && priorState != KeyLifecycleState.DISABLED) {
            throw new IllegalArgumentException("tombstone prior state must be ENABLED or DISABLED");
        }
        if (metadata.state() != KeyLifecycleState.DESTROYED) {
            throw new IllegalArgumentException("tombstone metadata must be DESTROYED");
        }
    }

    public KeyLifecycleState terminalState() {
        return metadata.state();
    }
}
