package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Outbound boundary for one durable, non-reusable AES nonce reservation. */
public interface NonceReservationPort {
    Reservation reserve(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext);

    record Reservation(long selectedCounter, long durableHighWater, byte[] nonce) {
        public Reservation {
            nonce = nonce.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }
}
