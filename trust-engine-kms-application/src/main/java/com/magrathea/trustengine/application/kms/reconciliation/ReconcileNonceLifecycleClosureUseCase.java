package com.magrathea.trustengine.application.kms.reconciliation;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
/**
 * Reconciles an already closed lifecycle boundary without ever reopening nonce admission.
 *
 * <p>Traceability: UC-KMS-NONCE-LIFECYCLE-RECOVERY, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class ReconcileNonceLifecycleClosureUseCase {
    private final RecoverableKeyCustodyPort custody;
    private final NonceAuthorityPort authority;

    public ReconcileNonceLifecycleClosureUseCase(
            RecoverableKeyCustodyPort custody, NonceAuthorityPort authority) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.authority = Objects.requireNonNull(authority, "authority");
    }

    public NonceAuthorityPort.AuthorityStatus reconcile(KeyHandle keyHandle) {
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
