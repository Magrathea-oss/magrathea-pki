package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;

/**
 * Void provider-entry boundary receiving only an already durably reserved nonce.
 *
 * <p>This boundary performs no cryptography and returns no encryption result.</p>
 */
public interface NonceAwareEncryptionProviderEntryPort {
    void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme, byte[] nonce);
}
