package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import java.time.Clock;

/**
 * Generates a provider-neutral KMS key and records its creation.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-001, REQ-KMS-PLAINTEXT-CUSTODY-009, and
 * REQ-KMS-PLAINTEXT-CUSTODY-010;
 * {@code features/kms/key-lifecycle.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class GenerateKeyUseCase {
    private final KeyCustodyPort custodyPort;
    private final KeyAuditPort auditPort;
    private final Clock clock;

    public GenerateKeyUseCase(KeyCustodyPort custodyPort, KeyAuditPort auditPort, Clock clock) {
        this.custodyPort = custodyPort;
        this.auditPort = auditPort;
        this.clock = clock;
    }

    public GenerateKeyResult generate(GenerateKeyCommand command) {
        KeyMetadata pendingAudit = new KeyMetadata(
                command.algorithm(),
                command.usages(),
                command.label(),
                KeyLifecycleState.PENDING_AUDIT,
                KeyOrigin.GENERATED,
                clock.instant());
        CustodiedKey custodiedKey = custodyPort.generateAndStore(pendingAudit);
        auditPort.record(new KeyAuditEvent(
                KeyAuditEventType.KEY_CREATED,
                custodiedKey.keyHandle(),
                command.authenticatedCallerIdentity(),
                pendingAudit.createdAt()));
        KeyMetadata enabled = pendingAudit.completeAuditBackedActivation();
        custodyPort.commitMetadataTransition(custodiedKey.keyHandle(), enabled);
        return new GenerateKeyResult(
                custodiedKey.keyHandle(), custodiedKey.subjectPublicKeyInfo(), enabled);
    }
}
