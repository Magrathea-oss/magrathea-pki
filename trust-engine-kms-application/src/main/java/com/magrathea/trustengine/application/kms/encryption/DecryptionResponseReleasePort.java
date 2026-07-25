package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;
/** Authorizes plaintext response release without receiving plaintext or provider state. */
@FunctionalInterface
public interface DecryptionResponseReleasePort {
    void authorizeRelease(KeyHandle keyHandle);
}
