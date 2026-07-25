package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
/** Provider-neutral per-handle boundary for in-process cryptographic-use admission and drain. */
public interface KeyUseAdmissionPort {
    Admission admitCryptographicUse(KeyHandle keyHandle);

    void commitIntentCloseAndDrain(KeyHandle keyHandle, Runnable durableIntentCommit);

    interface Admission extends AutoCloseable {
        @Override
        void close();
    }
}
