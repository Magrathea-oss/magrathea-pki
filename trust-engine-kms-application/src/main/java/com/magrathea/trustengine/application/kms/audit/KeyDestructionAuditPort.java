package com.magrathea.trustengine.application.kms.audit;

/** Durable outbox boundary that enforces one destruction event per stable operation identity. */
public interface KeyDestructionAuditPort {
    void recordDestructionOnce(KeyAuditEvent event);

    boolean containsCommittedDestruction(KeyAuditEvent event);
}
