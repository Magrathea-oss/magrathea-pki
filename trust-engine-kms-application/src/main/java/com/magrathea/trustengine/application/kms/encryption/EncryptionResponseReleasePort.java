package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.key.KeyHandle;
/** Opaque response-release signal; it carries no envelope or cryptographic result. */
@FunctionalInterface
public interface EncryptionResponseReleasePort {
    void release(KeyHandle keyHandle);
}
