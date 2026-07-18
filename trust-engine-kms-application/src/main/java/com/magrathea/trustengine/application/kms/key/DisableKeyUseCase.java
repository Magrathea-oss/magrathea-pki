package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

/**
 * Disables one currently enabled key through provider-neutral custody boundaries.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-006, REQ-KMS-ENCRYPTION-005;
 * {@code features/kms/key-lifecycle.feature} and {@code features/kms/key-encryption.feature};
 * ARC42 requirements appendix,
 * KMS Key Lifecycle Management.</p>
 */
public final class DisableKeyUseCase {
    private final RecoverableKeyCustodyPort recoveryPort;
    private final KeyCustodyPort custodyPort;
    private final AesMagnonceClosure aesMagnonceClosure;

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort) {
        this(recoveryPort, custodyPort, FailClosedAesMagnonceClosure.INSTANCE);
    }

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort,
            KeyUseAdmissionPort admissionPort,
            MagnonceAuthorityPort nonceAuthority) {
        this(
                recoveryPort,
                custodyPort,
                new ConfiguredAesMagnonceClosure(admissionPort, nonceAuthority));
    }

    private DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort,
            AesMagnonceClosure aesMagnonceClosure) {
        this.recoveryPort = java.util.Objects.requireNonNull(recoveryPort, "recoveryPort");
        this.custodyPort = java.util.Objects.requireNonNull(custodyPort, "custodyPort");
        this.aesMagnonceClosure = java.util.Objects.requireNonNull(
                aesMagnonceClosure, "aesMagnonceClosure");
    }

    public KeyMetadata disable(KeyHandle keyHandle) {
        RecoveredCustodiedKey recovered = recoveryPort.recoverCommitted(keyHandle);
        KeyMetadata current = recovered.metadata();
        if (current.algorithm() == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                    .orElseThrow(EncryptionNonceAllocationFailureException::new);
            aesMagnonceClosure.closeAndDrain(keyHandle, context);
        }
        KeyMetadata disabled = current.completeOperatorDisable();
        custodyPort.commitMetadataTransition(keyHandle, disabled);
        return disabled;
    }

    @FunctionalInterface
    private interface AesMagnonceClosure {
        void closeAndDrain(KeyHandle keyHandle, RecoveredSecretCustodyContext context);
    }

    private enum FailClosedAesMagnonceClosure implements AesMagnonceClosure {
        INSTANCE;

        @Override
        public void closeAndDrain(
                KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private static final class ConfiguredAesMagnonceClosure implements AesMagnonceClosure {
        private final KeyUseAdmissionPort admissionPort;
        private final MagnonceAuthorityPort nonceAuthority;

        private ConfiguredAesMagnonceClosure(
                KeyUseAdmissionPort admissionPort, MagnonceAuthorityPort nonceAuthority) {
            this.admissionPort = java.util.Objects.requireNonNull(
                    admissionPort, "admissionPort");
            this.nonceAuthority = java.util.Objects.requireNonNull(
                    nonceAuthority, "nonceAuthority");
        }

        @Override
        public void closeAndDrain(
                KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
            admissionPort.commitIntentCloseAndDrain(
                    keyHandle, () -> nonceAuthority.close(keyHandle, context));
        }
    }
}
