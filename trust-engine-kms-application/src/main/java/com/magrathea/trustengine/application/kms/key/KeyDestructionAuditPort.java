package com.magrathea.trustengine.application.kms.key;

/** Durable outbox boundary that enforces one destruction event per stable operation identity. */
public interface KeyDestructionAuditPort {
    void recordDestructionOnce(KeyAuditEvent event);

    boolean containsCommittedDestruction(KeyAuditEvent event);
}
