package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntryPort;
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
    private final AesNonceAuthorityClosure aesNonceAuthorityClosure;

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort) {
        this(recoveryPort, custodyPort, FailClosedAesNonceAuthorityClosure.INSTANCE);
    }

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort,
            LifecycleAdmittedAesProviderEntryPort providerEntry,
            NonceAuthorityPort nonceAuthority) {
        this(
                recoveryPort,
                custodyPort,
                new ConfiguredAesNonceAuthorityClosure(providerEntry, nonceAuthority));
    }

    private DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort,
            AesNonceAuthorityClosure aesNonceAuthorityClosure) {
        this.recoveryPort = java.util.Objects.requireNonNull(recoveryPort, "recoveryPort");
        this.custodyPort = java.util.Objects.requireNonNull(custodyPort, "custodyPort");
        this.aesNonceAuthorityClosure = java.util.Objects.requireNonNull(
                aesNonceAuthorityClosure, "aesNonceAuthorityClosure");
    }

    public KeyMetadata disable(KeyHandle keyHandle) {
        RecoveredCustodiedKey recovered = recoveryPort.recoverCommitted(keyHandle);
        KeyMetadata current = recovered.metadata();
        if (current.algorithm() == com.magrathea.trustengine.kms.key.KmsKeyAlgorithm.AES_256) {
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                    .orElseThrow(EncryptionNonceAllocationFailureException::new);
            aesNonceAuthorityClosure.closeAndDrain(keyHandle, context);
        }
        KeyMetadata disabled = current.completeOperatorDisable();
        custodyPort.commitMetadataTransition(keyHandle, disabled);
        return disabled;
    }

    @FunctionalInterface
    private interface AesNonceAuthorityClosure {
        void closeAndDrain(KeyHandle keyHandle, RecoveredSecretCustodyContext context);
    }

    private enum FailClosedAesNonceAuthorityClosure implements AesNonceAuthorityClosure {
        INSTANCE;

        @Override
        public void closeAndDrain(
                KeyHandle keyHandle, RecoveredSecretCustodyContext context) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private static final class ConfiguredAesNonceAuthorityClosure
            implements AesNonceAuthorityClosure {
        private final KeyUseAdmissionPort admissionPort;
        private final NonceAuthorityPort nonceAuthority;

        private ConfiguredAesNonceAuthorityClosure(
                LifecycleAdmittedAesProviderEntryPort providerEntry,
                NonceAuthorityPort nonceAuthority) {
            LifecycleAdmittedAesProviderEntryPort boundary = java.util.Objects.requireNonNull(
                    providerEntry, "providerEntry");
            this.admissionPort = java.util.Objects.requireNonNull(
                    boundary.keyUseAdmissionPort(), "providerEntry.keyUseAdmissionPort");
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
