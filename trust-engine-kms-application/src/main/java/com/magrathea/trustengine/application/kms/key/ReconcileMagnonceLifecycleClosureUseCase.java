package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/**
 * Reconciles an already closed lifecycle boundary without ever reopening MAGNONCE admission.
 *
 * <p>Traceability: UC-KMS-NONCE-LIFECYCLE-RECOVERY, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class ReconcileMagnonceLifecycleClosureUseCase {
    private final RecoverableKeyCustodyPort custody;
    private final MagnonceAuthorityPort authority;

    public ReconcileMagnonceLifecycleClosureUseCase(
            RecoverableKeyCustodyPort custody, MagnonceAuthorityPort authority) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.authority = Objects.requireNonNull(authority, "authority");
    }

    public MagnonceAuthorityPort.AuthorityStatus reconcile(KeyHandle keyHandle) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        RecoveredCustodiedKey recovered = Objects.requireNonNull(
                custody.recoverCommitted(exactHandle), "recoveredKey");
        if (!exactHandle.equals(recovered.keyHandle())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                .orElseThrow(EncryptionNonceAllocationFailureException::new);
        return authority.recoverLifecycleClosure(exactHandle, context);
    }
}
