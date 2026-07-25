package com.magrathea.trustengine.application.kms.audit;

import java.util.Objects;
/**
 * Internal application entry point for publishing one durable key-destruction audit event.
 *
 * <p>Traceability: UC-AUDIT-REVIEW, REQ-KMS-KEY-AUDIT-003 and REQ-KMS-KEY-AUDIT-005;
 * {@code features/kms/key-audit.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class InternalKeyAuditPublisher {
    private final KeyDestructionAuditPort auditPort;

    public InternalKeyAuditPublisher(KeyDestructionAuditPort auditPort) {
        this.auditPort = Objects.requireNonNull(auditPort, "auditPort");
    }

    public void publishDestruction(KeyAuditEvent event) {
        auditPort.recordDestructionOnce(Objects.requireNonNull(event, "event"));
    }
}
