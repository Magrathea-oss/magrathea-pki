package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;
import java.util.Objects;

public record KeyAuditEvent(
        KeyAuditEventType type,
        KeyHandle keyHandle,
        String callerIdentity,
        Instant occurredAt,
        DestructionOperationId destructionOperationId,
        String assuranceScope
) {
    public KeyAuditEvent(
            KeyAuditEventType type,
            KeyHandle keyHandle,
            String callerIdentity,
            Instant occurredAt) {
        this(type, keyHandle, callerIdentity, occurredAt, null, null);
    }

    public KeyAuditEvent {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(callerIdentity, "callerIdentity");
        Objects.requireNonNull(occurredAt, "occurredAt");
        if (type == KeyAuditEventType.KEY_DESTROYED) {
            Objects.requireNonNull(destructionOperationId, "destructionOperationId");
            Objects.requireNonNull(assuranceScope, "assuranceScope");
            if (destructionOperationId.token().isBlank() || assuranceScope.isBlank()) {
                throw new IllegalArgumentException("Destruction event identity and scope must not be blank");
            }
        } else if (destructionOperationId != null || assuranceScope != null) {
            throw new IllegalArgumentException("Creation events cannot carry destruction fields");
        }
    }
}
