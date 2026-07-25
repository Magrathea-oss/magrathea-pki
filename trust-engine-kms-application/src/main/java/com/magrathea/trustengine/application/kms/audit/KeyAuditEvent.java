package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
public record KeyAuditEvent(
        KeyAuditEventType type,
        KeyHandle keyHandle,
        String callerIdentity,
        Instant occurredAt,
        DestructionOperationId destructionOperationId,
        String assuranceScope,
        KeyDestructionAuditOutcome terminalOutcome
) {
    public KeyAuditEvent(
            KeyAuditEventType type,
            KeyHandle keyHandle,
            String callerIdentity,
            Instant occurredAt) {
        this(type, keyHandle, callerIdentity, occurredAt, null, null, null);
    }

    public KeyAuditEvent(
            KeyAuditEventType type,
            KeyHandle keyHandle,
            String callerIdentity,
            Instant occurredAt,
            DestructionOperationId destructionOperationId,
            String assuranceScope) {
        this(
                type,
                keyHandle,
                callerIdentity,
                occurredAt,
                destructionOperationId,
                assuranceScope,
                type == KeyAuditEventType.KEY_DESTROYED
                        ? KeyDestructionAuditOutcome.SUCCESS
                        : null);
    }

    public KeyAuditEvent {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(occurredAt, "occurredAt");
        if (type == KeyAuditEventType.KEY_DESTROYED) {
            Objects.requireNonNull(destructionOperationId, "destructionOperationId");
            Objects.requireNonNull(assuranceScope, "assuranceScope");
            Objects.requireNonNull(terminalOutcome, "terminalOutcome");
            if (destructionOperationId.token().isBlank() || assuranceScope.isBlank()) {
                throw new IllegalArgumentException("Destruction event identity and scope must not be blank");
            }
        } else if (destructionOperationId != null || assuranceScope != null || terminalOutcome != null) {
            throw new IllegalArgumentException("Creation events cannot carry destruction fields");
        }
    }
}
