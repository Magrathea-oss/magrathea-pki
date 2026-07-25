package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Provider-neutral encryption boundary for an admitted request and durably reserved nonce. */
@FunctionalInterface
public interface AesGcmEncryptionPort {
    AesGcmEncryptionResult encrypt(
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] nonce,
            byte[] canonicalAad,
            byte[] plaintext);
}
