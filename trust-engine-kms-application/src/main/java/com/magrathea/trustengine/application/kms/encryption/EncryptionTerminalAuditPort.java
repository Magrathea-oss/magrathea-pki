package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Durable terminal boundary for one provider-accepted encryption use. */
@FunctionalInterface
public interface EncryptionTerminalAuditPort {
    void commitSuccessfulEncrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);
}
