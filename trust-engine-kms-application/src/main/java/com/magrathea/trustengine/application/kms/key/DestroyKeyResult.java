package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import java.time.Instant;
import java.util.Objects;

/** Exact non-secret terminal destruction result, durable and replayable from its tombstone. */
public record DestroyKeyResult(
        KeyHandle keyHandle,
        DestructionOperationId operationId,
        String originalAuthorizedCallerIdentity,
        Instant requestedAt,
        Instant completedAt,
        KeyLifecycleState priorState,
        KeyLifecycleState terminalState,
        String providerIdentity,
        String assuranceScope) {
    public DestroyKeyResult {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(originalAuthorizedCallerIdentity, "originalAuthorizedCallerIdentity");
        Objects.requireNonNull(requestedAt, "requestedAt");
        Objects.requireNonNull(completedAt, "completedAt");
        Objects.requireNonNull(priorState, "priorState");
        Objects.requireNonNull(terminalState, "terminalState");
        Objects.requireNonNull(providerIdentity, "providerIdentity");
        Objects.requireNonNull(assuranceScope, "assuranceScope");
        if (originalAuthorizedCallerIdentity.isBlank()
                || providerIdentity.isBlank()
                || assuranceScope.isBlank()) {
            throw new IllegalArgumentException("destruction result identities and scope must not be blank");
        }
        if (completedAt.isBefore(requestedAt)) {
            throw new IllegalArgumentException("destruction completion must not precede its request");
        }
        if (terminalState != KeyLifecycleState.DESTROYED) {
            throw new IllegalArgumentException("completed destruction result must be terminally DESTROYED");
        }
    }

    public static DestroyKeyResult fromTombstone(KeyDestructionTombstone tombstone) {
        Objects.requireNonNull(tombstone, "tombstone");
        return new DestroyKeyResult(
                tombstone.keyHandle(),
                tombstone.operationId(),
                tombstone.callerIdentity(),
                tombstone.requestedAt(),
                tombstone.completedAt(),
                tombstone.priorState(),
                tombstone.terminalState(),
                tombstone.providerIdentity(),
                tombstone.assuranceScope());
    }
}
