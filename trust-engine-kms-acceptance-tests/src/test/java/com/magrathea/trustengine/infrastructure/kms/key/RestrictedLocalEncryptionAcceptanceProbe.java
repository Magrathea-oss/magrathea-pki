package com.magrathea.trustengine.infrastructure.kms.key;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Infrastructure-side independent authentication probe for restricted-local acceptance evidence. */
public final class RestrictedLocalEncryptionAcceptanceProbe {
    private RestrictedLocalEncryptionAcceptanceProbe() {
    }

    public static byte[] authenticateAndDecrypt(
            byte[] rawKey,
            byte[] nonce,
            byte[] aad,
            byte[] ciphertext,
            byte[] tag) {
        byte[] keyCopy = rawKey.clone();
        byte[] combined = new byte[ciphertext.length + tag.length];
        System.arraycopy(ciphertext, 0, combined, 0, ciphertext.length);
        System.arraycopy(tag, 0, combined, ciphertext.length, tag.length);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(keyCopy, "AES"),
                    new GCMParameterSpec(128, nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(combined);
        } catch (GeneralSecurityException failure) {
            throw new AssertionError("Independent restricted-local authentication failed", failure);
        } finally {
            Arrays.fill(keyCopy, (byte) 0);
            Arrays.fill(combined, (byte) 0);
        }
    }
}
