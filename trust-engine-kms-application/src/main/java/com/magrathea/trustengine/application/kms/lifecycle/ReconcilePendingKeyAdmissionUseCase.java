package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditQueryPort;
/**
 * Reports durable custody and exact matching outbox evidence without changing either store.
 *
 * <p>Traceability: REQ-KMS-PLAINTEXT-CUSTODY-011 and REQ-KMS-PLAINTEXT-CUSTODY-012;
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * Restricted Plaintext Custody.</p>
 */
public final class ReconcilePendingKeyAdmissionUseCase {
    private final RecoverableKeyCustodyPort custodyPort;
    private final KeyAuditQueryPort auditQueryPort;

    public ReconcilePendingKeyAdmissionUseCase(
            RecoverableKeyCustodyPort custodyPort,
            KeyAuditQueryPort auditQueryPort) {
        this.custodyPort = custodyPort;
        this.auditQueryPort = auditQueryPort;
    }

    public PendingKeyAdmissionReport reconcile(KeyHandle keyHandle, String authenticatedCallerIdentity) {
        RecoveredCustodiedKey recovered = custodyPort.recoverCommitted(keyHandle);
        KeyAuditEvent expectedEvent = new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                recovered.keyHandle(),
                authenticatedCallerIdentity,
                recovered.metadata().createdAt());
        return new PendingKeyAdmissionReport(
                recovered.keyHandle(),
                recovered.metadata().state(),
                auditQueryPort.containsCommitted(expectedEvent));
    }
}
