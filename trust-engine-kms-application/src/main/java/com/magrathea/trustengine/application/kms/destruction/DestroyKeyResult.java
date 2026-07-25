package com.magrathea.trustengine.application.kms.destruction;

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
        DestructionAssuranceReport destructionAssuranceReport) {
    public DestroyKeyResult {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(operationId, "operationId");
        Objects.requireNonNull(originalAuthorizedCallerIdentity, "originalAuthorizedCallerIdentity");
        Objects.requireNonNull(requestedAt, "requestedAt");
        Objects.requireNonNull(completedAt, "completedAt");
        Objects.requireNonNull(priorState, "priorState");
        Objects.requireNonNull(terminalState, "terminalState");
        Objects.requireNonNull(destructionAssuranceReport, "destructionAssuranceReport");
        if (originalAuthorizedCallerIdentity.isBlank()) {
            throw new IllegalArgumentException("destruction result caller identity must not be blank");
        }
        if (completedAt.isBefore(requestedAt)) {
            throw new IllegalArgumentException("destruction completion must not precede its request");
        }
        if (terminalState != KeyLifecycleState.DESTROYED) {
            throw new IllegalArgumentException("completed destruction result must be terminally DESTROYED");
        }
    }

    public String providerIdentity() {
        return destructionAssuranceReport.providerIdentity();
    }

    public String assuranceScope() {
        return destructionAssuranceReport.assuranceScope();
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
                tombstone.destructionAssuranceReport());
    }
}
