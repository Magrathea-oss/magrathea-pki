package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Provider-neutral boundary for one restricted-local immutable MAGNONCE rename authority. */
public interface MagnonceAuthorityPort {
    void initialize(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    Reservation reserve(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    AuthorityStatus recover(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    AuthorityStatus recoverLifecycleClosure(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    void close(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    record Reservation(long selectedCounter, byte[] nonce) {
        public Reservation {
            nonce = nonce.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }

    enum AuthorityStatus {
        OPEN,
        LIFECYCLE_CLOSED,
        EXHAUSTED
    }
}
