package com.magrathea.trustengine.infrastructure.kms.audit;

/** Failure to establish the restricted local audit-outbox commit boundary. */
public final class KeyAuditOutboxFailure extends RuntimeException {
    KeyAuditOutboxFailure(String message, Throwable cause) {
        super(message, cause);
    }
}
