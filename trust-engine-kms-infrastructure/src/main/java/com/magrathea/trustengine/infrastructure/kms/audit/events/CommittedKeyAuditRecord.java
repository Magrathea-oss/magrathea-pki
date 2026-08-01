package com.magrathea.trustengine.infrastructure.kms.audit.events;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionAuditOutcome;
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
        String assuranceScope,
        KeyDestructionAuditOutcome terminalOutcome) {
}
