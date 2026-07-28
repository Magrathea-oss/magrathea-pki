package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.time.Instant;

public record KeyImportAuditEvent(
        KeyHandle keyHandle,
        String callerIdentity,
        Instant timestamp) {

    public KeyImportAuditEvent {
        if (keyHandle == null) {
            throw new IllegalArgumentException("keyHandle must not be null");
        }
        if (callerIdentity == null || callerIdentity.isBlank()) {
            throw new IllegalArgumentException("callerIdentity must be non-blank");
        }
        if (timestamp == null) {
            throw new IllegalArgumentException("timestamp must not be null");
        }
    }
}
