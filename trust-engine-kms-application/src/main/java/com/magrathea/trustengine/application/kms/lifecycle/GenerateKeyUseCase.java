package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import java.time.Clock;

import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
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
    private final AesMagnoncePublication aesMagnoncePublication;
    private final Clock clock;

    public GenerateKeyUseCase(KeyCustodyPort custodyPort, KeyAuditPort auditPort, Clock clock) {
        this(custodyPort, auditPort, FailClosedAesMagnoncePublication.INSTANCE, clock);
    }

    public GenerateKeyUseCase(
            KeyCustodyPort custodyPort,
            KeyAuditPort auditPort,
            RecoverableKeyCustodyPort recoveryPort,
            NonceAuthorityPort nonceAuthority,
            Clock clock) {
        this(
                custodyPort,
                auditPort,
                new ConfiguredAesMagnoncePublication(recoveryPort, nonceAuthority),
                clock);
    }

    private GenerateKeyUseCase(
            KeyCustodyPort custodyPort,
            KeyAuditPort auditPort,
            AesMagnoncePublication aesMagnoncePublication,
            Clock clock) {
        this.custodyPort = java.util.Objects.requireNonNull(custodyPort, "custodyPort");
        this.completePendingAdmission = new CompletePendingKeyAdmissionUseCase(custodyPort, auditPort);
        this.aesMagnoncePublication = java.util.Objects.requireNonNull(
                aesMagnoncePublication, "aesMagnoncePublication");
        this.clock = java.util.Objects.requireNonNull(clock, "clock");
    }

    public GenerateKeyResult generate(GenerateKeyCommand command) {
        aesMagnoncePublication.requireAvailable(command.algorithm());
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
        aesMagnoncePublication.initializeIfAes(pendingAudit, custodiedKey);
        return completePendingAdmission.complete(command.authenticatedCallerIdentity(), pendingKey);
    }

    private interface AesMagnoncePublication {
        void requireAvailable(com.magrathea.trustengine.kms.key.KmsKeyAlgorithm algorithm);

        void initializeIfAes(KeyMetadata metadata, CustodiedKey custodiedKey);
    }

    private enum FailClosedAesMagnoncePublication implements AesMagnoncePublication {
        INSTANCE;

        @Override
        public void requireAvailable(
                com.magrathea.trustengine.kms.key.KmsKeyAlgorithm algorithm) {
            if (algorithm == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
                throw new EncryptionNonceAllocationFailureException();
            }
        }

        @Override
        public void initializeIfAes(KeyMetadata metadata, CustodiedKey custodiedKey) {
            if (metadata.algorithm()
                    == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
                throw new EncryptionNonceAllocationFailureException();
            }
        }
    }

    private static final class ConfiguredAesMagnoncePublication
            implements AesMagnoncePublication {
        private final RecoverableKeyCustodyPort recoveryPort;
        private final NonceAuthorityPort nonceAuthority;

        private ConfiguredAesMagnoncePublication(
                RecoverableKeyCustodyPort recoveryPort,
                NonceAuthorityPort nonceAuthority) {
            this.recoveryPort = java.util.Objects.requireNonNull(recoveryPort, "recoveryPort");
            this.nonceAuthority = java.util.Objects.requireNonNull(nonceAuthority, "nonceAuthority");
        }

        @Override
        public void requireAvailable(
                com.magrathea.trustengine.kms.key.KmsKeyAlgorithm algorithm) {
            java.util.Objects.requireNonNull(algorithm, "algorithm");
        }

        @Override
        public void initializeIfAes(KeyMetadata metadata, CustodiedKey custodiedKey) {
            if (metadata.algorithm()
                    != com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
                return;
            }
            RecoveredCustodiedKey recovered = java.util.Objects.requireNonNull(
                    recoveryPort.recoverCommitted(custodiedKey.keyHandle()), "recoveredKey");
            if (!custodiedKey.keyHandle().equals(recovered.keyHandle())) {
                throw new EncryptionNonceAllocationFailureException();
            }
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                    .orElseThrow(EncryptionNonceAllocationFailureException::new);
            nonceAuthority.initialize(custodiedKey.keyHandle(), context);
        }
    }
}
