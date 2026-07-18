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
 * REQ-KMS-PLAINTEXT-CUSTODY-009, REQ-KMS-PLAINTEXT-CUSTODY-010,
 * REQ-KMS-PLAINTEXT-CUSTODY-011, and REQ-KMS-ENCRYPTION-005;
 * {@code features/kms/key-lifecycle.feature}, {@code features/kms/key-audit.feature},
 * {@code features/kms/key-encryption.feature}, and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class GenerateKeyUseCase {
    private final KeyCustodyPort custodyPort;
    private final CompletePendingKeyAdmissionUseCase completePendingAdmission;
    private final RecoverableKeyCustodyPort recoveryPort;
    private final MagnonceAuthorityPort nonceAuthority;
    private final Clock clock;

    public GenerateKeyUseCase(KeyCustodyPort custodyPort, KeyAuditPort auditPort, Clock clock) {
        this(custodyPort, auditPort, null, null, clock);
    }

    public GenerateKeyUseCase(
            KeyCustodyPort custodyPort,
            KeyAuditPort auditPort,
            RecoverableKeyCustodyPort recoveryPort,
            MagnonceAuthorityPort nonceAuthority,
            Clock clock) {
        this.custodyPort = java.util.Objects.requireNonNull(custodyPort, "custodyPort");
        this.completePendingAdmission = new CompletePendingKeyAdmissionUseCase(custodyPort, auditPort);
        if ((recoveryPort == null) != (nonceAuthority == null)) {
            throw new IllegalArgumentException("AES MAGNONCE recovery and authority ports are paired");
        }
        this.recoveryPort = recoveryPort;
        this.nonceAuthority = nonceAuthority;
        this.clock = java.util.Objects.requireNonNull(clock, "clock");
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
        if (pendingAudit.algorithm() == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256
                && nonceAuthority != null) {
            RecoveredCustodiedKey recovered = java.util.Objects.requireNonNull(
                    recoveryPort.recoverCommitted(custodiedKey.keyHandle()), "recoveredKey");
            if (!custodiedKey.keyHandle().equals(recovered.keyHandle())) {
                throw new EncryptionNonceAllocationFailureException();
            }
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                    .orElseThrow(EncryptionNonceAllocationFailureException::new);
            nonceAuthority.initialize(custodiedKey.keyHandle(), context);
        }
        return completePendingAdmission.complete(command.authenticatedCallerIdentity(), pendingKey);
    }
}
