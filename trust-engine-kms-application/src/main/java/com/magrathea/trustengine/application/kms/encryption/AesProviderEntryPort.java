package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
/**
 * Marks entry to an AES provider boundary after every admission gate has passed.
 *
 * <p>This port does not define cryptographic inputs or results and therefore makes no encryption or
 * decryption claim.</p>
 */
public interface AesProviderEntryPort {
    void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);

    void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme);
}
