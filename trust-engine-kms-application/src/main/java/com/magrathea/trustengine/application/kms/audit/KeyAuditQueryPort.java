package com.magrathea.trustengine.application.kms.audit;

/** Provider-neutral read-only boundary for exact committed key-audit event lookup. */
public interface KeyAuditQueryPort {
    boolean containsCommitted(KeyAuditEvent expectedEvent);
}
