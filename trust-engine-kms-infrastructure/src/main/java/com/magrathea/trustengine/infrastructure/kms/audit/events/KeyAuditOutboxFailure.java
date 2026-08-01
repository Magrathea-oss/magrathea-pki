package com.magrathea.trustengine.infrastructure.kms.audit.events;

/** Failure to establish the restricted local audit-outbox commit boundary. */
public final class KeyAuditOutboxFailure extends RuntimeException {
    public KeyAuditOutboxFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
