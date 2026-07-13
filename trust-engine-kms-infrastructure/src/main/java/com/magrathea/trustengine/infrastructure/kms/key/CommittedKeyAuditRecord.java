package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.KeyAuditEventType;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;

/** Checksum-validated event read from the restricted local audit outbox. */
public record CommittedKeyAuditRecord(
        KeyAuditEventType type,
        KeyHandle keyHandle,
        String callerIdentity,
        Instant occurredAt,
        DestructionOperationId destructionOperationId,
        String assuranceScope) {
    public CommittedKeyAuditRecord(
            KeyAuditEventType type,
            KeyHandle keyHandle,
            String callerIdentity,
            Instant occurredAt) {
        this(type, keyHandle, callerIdentity, occurredAt, null, null);
    }
}
