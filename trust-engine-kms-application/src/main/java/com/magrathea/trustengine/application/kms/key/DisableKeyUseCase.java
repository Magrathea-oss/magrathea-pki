package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

/**
 * Disables one currently enabled key through provider-neutral custody boundaries.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-006;
 * {@code features/kms/key-lifecycle.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management.</p>
 */
public final class DisableKeyUseCase {
    private final RecoverableKeyCustodyPort recoveryPort;
    private final KeyCustodyPort custodyPort;

    public DisableKeyUseCase(
            RecoverableKeyCustodyPort recoveryPort,
            KeyCustodyPort custodyPort) {
        this.recoveryPort = recoveryPort;
        this.custodyPort = custodyPort;
    }

    public KeyMetadata disable(KeyHandle keyHandle) {
        KeyMetadata current = recoveryPort.recoverCommitted(keyHandle).metadata();
        KeyMetadata disabled = current.completeOperatorDisable();
        custodyPort.commitMetadataTransition(keyHandle, disabled);
        return disabled;
    }
}
