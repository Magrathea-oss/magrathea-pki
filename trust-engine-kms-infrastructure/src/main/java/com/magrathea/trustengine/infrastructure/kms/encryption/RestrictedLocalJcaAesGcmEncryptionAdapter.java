package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionPort;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort;
import com.magrathea.trustengine.application.kms.encryption.AesGcmEncryptionResult;
import com.magrathea.trustengine.application.kms.encryption.EncryptionProviderFailureException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Restricted-local JCA authenticated-encryption adapter backed by exact committed raw AES custody.
 *
 * <p>JCA vocabulary and secret material remain confined to this infrastructure boundary. Temporary
 * raw-key, plaintext, AAD, and combined-result arrays are cleared when practical.</p>
 */
public final class RestrictedLocalJcaAesGcmEncryptionAdapter implements AesGcmEncryptionPort {
    private static final int KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int TAG_BITS = TAG_BYTES * Byte.SIZE;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private final PlainFileKeyStoreAdapter custody;
    private final AesGcmEnvelopeCodecPort envelopeCodec;

    public RestrictedLocalJcaAesGcmEncryptionAdapter(PlainFileKeyStoreAdapter custody) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.envelopeCodec = new AuditEnvelopeCodecAdapter();
    }

    @Override
    public AesGcmEncryptionResult encrypt(
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] nonce,
            byte[] canonicalAad,
            byte[] plaintext) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        byte[] nonceCopy = Objects.requireNonNull(nonce, "nonce").clone();
        byte[] aadCopy = Objects.requireNonNull(canonicalAad, "canonicalAad").clone();
        byte[] plaintextCopy = Objects.requireNonNull(plaintext, "plaintext").clone();
        byte[] rawKey = null;
        byte[] combined = null;
        try {
            if (encryptionScheme != KmsEncryptionScheme.AES_256_GCM
                    || nonceCopy.length != NONCE_BYTES
                    || !Arrays.equals(
                            aadCopy,
                            envelopeCodec.canonicalAad(exactHandle, plaintextCopy.length))) {
                throw new EncryptionProviderFailureException();
            }
            rawKey = custody.loadCommittedRawAes256(exactHandle);
            if (rawKey.length != KEY_BYTES) {
                throw new EncryptionProviderFailureException();
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(rawKey, "AES"),
                    new GCMParameterSpec(TAG_BITS, nonceCopy));
            cipher.updateAAD(aadCopy);
            combined = cipher.doFinal(plaintextCopy);
            if (combined.length != plaintextCopy.length + TAG_BYTES) {
                throw new EncryptionProviderFailureException();
            }
            int tagOffset = combined.length - TAG_BYTES;
            return new AesGcmEncryptionResult(
                    Arrays.copyOf(combined, tagOffset),
                    Arrays.copyOfRange(combined, tagOffset, combined.length));
        } catch (EncryptionProviderFailureException failure) {
            throw failure;
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new EncryptionProviderFailureException();
        } finally {
            Arrays.fill(nonceCopy, (byte) 0);
            Arrays.fill(aadCopy, (byte) 0);
            Arrays.fill(plaintextCopy, (byte) 0);
            if (rawKey != null) {
                Arrays.fill(rawKey, (byte) 0);
            }
            if (combined != null) {
                Arrays.fill(combined, (byte) 0);
            }
        }
    }
}
