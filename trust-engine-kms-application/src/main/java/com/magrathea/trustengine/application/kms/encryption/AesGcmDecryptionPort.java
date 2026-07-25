package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Provider-neutral authenticated-decryption boundary for one complete admitted envelope. */
@FunctionalInterface
public interface AesGcmDecryptionPort {
    byte[] decrypt(
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] nonce,
            byte[] canonicalAad,
            byte[] ciphertext,
            byte[] tag);
}
