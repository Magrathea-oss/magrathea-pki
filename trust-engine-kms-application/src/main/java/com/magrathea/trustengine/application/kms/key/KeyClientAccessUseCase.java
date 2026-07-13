package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.List;

/**
 * Applies the common lifecycle usability gate to provider-neutral client key access.
 *
 * <p>Traceability: REQ-KMS-KEY-LIFECYCLE-004, REQ-KMS-PLAINTEXT-CUSTODY-011, and
 * REQ-KMS-PLAINTEXT-CUSTODY-012; {@code features/kms/key-lifecycle.feature} and
 * {@code features/kms/restricted-plaintext-custody.feature}; ARC42 requirements appendix,
 * KMS Key Lifecycle Management and Restricted Plaintext Custody.</p>
 */
public final class KeyClientAccessUseCase {
    private final RecoverableKeyCustodyPort custodyPort;

    public KeyClientAccessUseCase(RecoverableKeyCustodyPort custodyPort) {
        this.custodyPort = custodyPort;
    }

    /** Returns ordinary-list entries without defining a client-visible ordering guarantee. */
    public List<KeyListEntry> listKeys() {
        return custodyPort.recoverAllCommitted().stream()
                .filter(recovered -> recovered.metadata().state().permitsCryptographicUse())
                .map(recovered -> new KeyListEntry(recovered.keyHandle(), recovered.metadata()))
                .toList();
    }

    public boolean isVisibleInOrdinaryKeyList(KeyHandle keyHandle) {
        return custodyPort.recoverCommitted(keyHandle).metadata().state().permitsCryptographicUse();
    }

    public void authorizeDirectRead(KeyHandle keyHandle) {
        requireCryptographicUse(custodyPort.recoverCommitted(keyHandle));
    }

    public void authorizeCryptographicUse(KeyHandle keyHandle) {
        requireCryptographicUse(custodyPort.recoverCommitted(keyHandle));
    }

    private static void requireCryptographicUse(RecoveredCustodiedKey recovered) {
        if (!recovered.metadata().state().permitsCryptographicUse()) {
            throw new KeyNotUsableException(recovered.keyHandle(), recovered.metadata().state());
        }
    }
}
