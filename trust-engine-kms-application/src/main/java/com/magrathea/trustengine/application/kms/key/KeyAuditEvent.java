package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.time.Instant;

public record KeyAuditEvent(
        KeyAuditEventType type,
        KeyHandle keyHandle,
        String callerIdentity,
        Instant occurredAt
) {
}
