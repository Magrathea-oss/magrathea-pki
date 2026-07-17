package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import java.time.Clock;

/**
 * Generates a provider-neutral KMS key and records its creation.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-001, REQ-KMS-KEY-LIFECYCLE-002,
 * REQ-KMS-KEY-AUDIT-001,
 * REQ-KMS-PLAINTEXT-CUSTODY-009, REQ-KMS-PLAINTEXT-CUSTODY-010, and
 * REQ-KMS-PLAINTEXT-CUSTODY-011; {@code features/kms/key-lifecycle.feature},
 * {@code features/kms/key-audit.feature}, and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class GenerateKeyUseCase {
    private final KeyCustodyPort custodyPort;
    private final CompletePendingKeyAdmissionUseCase completePendingAdmission;
    private final Clock clock;

    public GenerateKeyUseCase(KeyCustodyPort custodyPort, KeyAuditPort auditPort, Clock clock) {
        this.custodyPort = custodyPort;
        this.completePendingAdmission = new CompletePendingKeyAdmissionUseCase(custodyPort, auditPort);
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
        RecoveredCustodiedKey pendingKey = new RecoveredCustodiedKey(
                custodiedKey.keyHandle(), custodiedKey.subjectPublicKeyInfo(), pendingAudit);
        return completePendingAdmission.complete(command.authenticatedCallerIdentity(), pendingKey);
    }
}
