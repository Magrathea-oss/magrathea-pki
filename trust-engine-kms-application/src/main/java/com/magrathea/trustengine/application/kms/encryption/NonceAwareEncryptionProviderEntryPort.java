package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Provider-entry boundary receiving only an already durably reserved nonce. */
public interface NonceAwareEncryptionProviderEntryPort {
    void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme, byte[] nonce);
}
