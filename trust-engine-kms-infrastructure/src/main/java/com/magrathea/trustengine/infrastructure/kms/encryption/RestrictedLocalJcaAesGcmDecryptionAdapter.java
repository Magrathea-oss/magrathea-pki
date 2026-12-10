package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.application.kms.encryption.AesGcmDecryptionPort;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort;
import com.magrathea.trustengine.application.kms.encryption.DecryptionFailedException;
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
 * Restricted-local JCA authenticated-decryption adapter backed by committed raw AES custody.
 *
 * <p>The adapter retains all {@link Cipher#update(byte[], int, int)} output privately. It supplies
 * the detached tag only to the final operation, returns nothing until that operation authenticates
 * the complete ciphertext and tag, and validates the exact no-padding plaintext length. JCA
 * vocabulary, raw keys, provisional plaintext, and provider failures remain infrastructure-only.</p>
 */
public final class RestrictedLocalJcaAesGcmDecryptionAdapter implements AesGcmDecryptionPort {
    private static final int KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int TAG_BITS = TAG_BYTES * Byte.SIZE;
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    private final PlainFileKeyStoreAdapter custody;
    private final CipherFactory cipherFactory;
    private final AesGcmEnvelopeCodecPort envelopeCodec;

    public RestrictedLocalJcaAesGcmDecryptionAdapter(PlainFileKeyStoreAdapter custody) {
        this(custody, () -> Cipher.getInstance(TRANSFORMATION));
    }

    RestrictedLocalJcaAesGcmDecryptionAdapter(
            PlainFileKeyStoreAdapter custody, CipherFactory cipherFactory) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.cipherFactory = Objects.requireNonNull(cipherFactory, "cipherFactory");
        this.envelopeCodec = new AuditEnvelopeCodecAdapter();
    }

    @Override
    public byte[] decrypt(
            KeyHandle keyHandle,
            KmsEncryptionScheme encryptionScheme,
            byte[] nonce,
            byte[] canonicalAad,
            byte[] ciphertext,
            byte[] tag) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        byte[] nonceCopy = Objects.requireNonNull(nonce, "nonce").clone();
        byte[] aadCopy = Objects.requireNonNull(canonicalAad, "canonicalAad").clone();
        byte[] ciphertextCopy = Objects.requireNonNull(ciphertext, "ciphertext").clone();
        byte[] tagCopy = Objects.requireNonNull(tag, "tag").clone();
        byte[] rawKey = null;
        byte[] combinedInput = null;
        byte[] provisional = null;
        byte[] finalOutput = null;
        byte[] plaintext = null;
        try {
            if (encryptionScheme != KmsEncryptionScheme.AES_256_GCM
                    || nonceCopy.length != NONCE_BYTES
                    || tagCopy.length != TAG_BYTES
                    || !Arrays.equals(
                            aadCopy,
                            envelopeCodec.canonicalAad(
                                    exactHandle, ciphertextCopy.length))) {
                throw new DecryptionFailedException();
            }
            rawKey = custody.loadCommittedRawAes256(exactHandle);
            if (rawKey.length != KEY_BYTES) {
                throw new DecryptionFailedException();
            }
            combinedInput = new byte[Math.addExact(ciphertextCopy.length, tagCopy.length)];
            System.arraycopy(ciphertextCopy, 0, combinedInput, 0, ciphertextCopy.length);
            System.arraycopy(tagCopy, 0, combinedInput, ciphertextCopy.length, tagCopy.length);

            Cipher cipher = cipherFactory.create();
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(rawKey, "AES"),
                    new GCMParameterSpec(TAG_BITS, nonceCopy));
            cipher.updateAAD(aadCopy);
            provisional = cipher.update(combinedInput, 0, ciphertextCopy.length);
            finalOutput = cipher.doFinal(
                    combinedInput, ciphertextCopy.length, tagCopy.length);

            int provisionalLength = provisional == null ? 0 : provisional.length;
            int finalLength = finalOutput == null ? 0 : finalOutput.length;
            if (Math.addExact(provisionalLength, finalLength) != ciphertextCopy.length) {
                throw new DecryptionFailedException();
            }
            plaintext = new byte[ciphertextCopy.length];
            if (provisionalLength != 0) {
                System.arraycopy(provisional, 0, plaintext, 0, provisionalLength);
            }
            if (finalLength != 0) {
                System.arraycopy(finalOutput, 0, plaintext, provisionalLength, finalLength);
            }
            return plaintext.clone();
        } catch (DecryptionFailedException failure) {
            throw failure;
        } catch (GeneralSecurityException | RuntimeException failure) {
            throw new DecryptionFailedException();
        } finally {
            Arrays.fill(nonceCopy, (byte) 0);
            Arrays.fill(aadCopy, (byte) 0);
            Arrays.fill(ciphertextCopy, (byte) 0);
            Arrays.fill(tagCopy, (byte) 0);
            if (rawKey != null) {
                Arrays.fill(rawKey, (byte) 0);
            }
            if (combinedInput != null) {
                Arrays.fill(combinedInput, (byte) 0);
            }
            if (provisional != null) {
                Arrays.fill(provisional, (byte) 0);
            }
            if (finalOutput != null) {
                Arrays.fill(finalOutput, (byte) 0);
            }
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    @FunctionalInterface
    interface CipherFactory {
        Cipher create() throws GeneralSecurityException;
    }
}
