package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;

/** Trusted application authorization boundary with distinct AES operation semantics. */
public interface AesOperationAuthorizationPort {
    void authorizeEncrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);

    void authorizeDecrypt(
            String callerIdentity, KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);
}
