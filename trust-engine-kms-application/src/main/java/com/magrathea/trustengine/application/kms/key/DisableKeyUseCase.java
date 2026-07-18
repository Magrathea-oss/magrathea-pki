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
    private final KeyUseAdmissionPort admissionPort;
    private final MagnonceAuthorityPort nonceAuthority;

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort) {
        this(recoveryPort, custodyPort, null, null);
    }

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort,
            KeyUseAdmissionPort admissionPort,
            MagnonceAuthorityPort nonceAuthority) {
        this.recoveryPort = java.util.Objects.requireNonNull(recoveryPort, "recoveryPort");
        this.custodyPort = java.util.Objects.requireNonNull(custodyPort, "custodyPort");
        if ((admissionPort == null) != (nonceAuthority == null)) {
            throw new IllegalArgumentException("MAGNONCE admission and authority ports are paired");
        }
        this.admissionPort = admissionPort;
        this.nonceAuthority = nonceAuthority;
    }

    public KeyMetadata disable(KeyHandle keyHandle) {
        RecoveredCustodiedKey recovered = recoveryPort.recoverCommitted(keyHandle);
        KeyMetadata current = recovered.metadata();
        if (nonceAuthority != null && recovered.secretCustodyContext().isPresent()) {
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext().orElseThrow();
            admissionPort.commitIntentCloseAndDrain(
                    keyHandle, () -> nonceAuthority.close(keyHandle, context));
        }
        KeyMetadata disabled = current.completeOperatorDisable();
        custodyPort.commitMetadataTransition(keyHandle, disabled);
        return disabled;
    }
}
