package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyMetadata;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
/**
 * Completes the ordered audit and lifecycle phases for one durably custodied pending key.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-002, REQ-KMS-KEY-AUDIT-001,
 * REQ-KMS-PLAINTEXT-CUSTODY-010, REQ-KMS-PLAINTEXT-CUSTODY-011, and
 * REQ-KMS-PLAINTEXT-CUSTODY-012;
 * {@code features/kms/key-audit.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * Restricted Plaintext Custody.</p>
 */
public final class CompletePendingKeyAdmissionUseCase {
    private final KeyCustodyPort custodyPort;
    private final KeyAuditPort auditPort;

    public CompletePendingKeyAdmissionUseCase(KeyCustodyPort custodyPort, KeyAuditPort auditPort) {
        this.custodyPort = custodyPort;
        this.auditPort = auditPort;
    }

    public GenerateKeyResult complete(String authenticatedCallerIdentity, RecoveredCustodiedKey pendingKey) {
        auditPort.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                pendingKey.keyHandle(),
                authenticatedCallerIdentity,
                pendingKey.metadata().createdAt()));
        KeyMetadata enabled = pendingKey.metadata().completeAuditBackedActivation();
        custodyPort.commitMetadataTransition(pendingKey.keyHandle(), enabled);
        if (enabled.algorithm() == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
            return new GeneratedSecretKey(pendingKey.keyHandle(), enabled);
        }
        return new GeneratedAsymmetricKey(
                pendingKey.keyHandle(), pendingKey.subjectPublicKeyInfo(), enabled);
    }
}
