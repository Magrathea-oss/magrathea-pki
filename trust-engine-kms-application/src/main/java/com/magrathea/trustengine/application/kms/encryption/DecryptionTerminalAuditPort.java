package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Durable terminal boundary for one successfully authenticated decryption use. */
@FunctionalInterface
public interface DecryptionTerminalAuditPort {
    void commitSuccessfulDecrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);
}
