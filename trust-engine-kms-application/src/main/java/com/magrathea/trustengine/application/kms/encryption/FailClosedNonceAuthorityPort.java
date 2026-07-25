package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;

import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
/** Explicit nonce collaborator for compositions that do not support AES key lifecycle work. */
public final class FailClosedNonceAuthorityPort implements NonceAuthorityPort {
    @Override
    public void initialize(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        throw new EncryptionNonceAllocationFailureException();
    }

    @Override
    public Reservation reserve(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        throw new EncryptionNonceAllocationFailureException();
    }

    @Override
    public AuthorityStatus recover(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        throw new EncryptionNonceAllocationFailureException();
    }

    @Override
    public AuthorityStatus recoverLifecycleClosure(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        throw new EncryptionNonceAllocationFailureException();
    }

    @Override
    public void close(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        throw new EncryptionNonceAllocationFailureException();
    }
}
