package com.magrathea.trustengine.infrastructure.kms.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.magrathea.trustengine.application.kms.key.DecryptionFailedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;

/** Acceptance-only JCA probe for a provider that emits provisional update output. */
public final class ProvisionalPlaintextJcaAcceptanceProbe {
    private ProvisionalPlaintextJcaAcceptanceProbe() {
    }

    public static void verifyContainedUntilFinalAuthentication(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope,
            byte[] expectedPlaintext) {
        List<String> events = new ArrayList<>();
        try {
            Cipher provisionalCipher = mock(Cipher.class);
            when(provisionalCipher.update(any(byte[].class), anyInt(), anyInt()))
                    .thenAnswer(invocation -> {
                        events.add("provisional-update");
                        return expectedPlaintext.clone();
                    });
            when(provisionalCipher.doFinal(any(byte[].class), anyInt(), anyInt()))
                    .thenAnswer(invocation -> {
                        events.add("final-authenticated");
                        return new byte[0];
                    });
            RestrictedLocalJcaAesGcmDecryptionAdapter adapter =
                    new RestrictedLocalJcaAesGcmDecryptionAdapter(
                            custody, () -> provisionalCipher);

            byte[] plaintext = adapter.decrypt(
                    keyHandle,
                    KmsEncryptionScheme.AES_256_GCM,
                    envelope.nonce(),
                    envelope.canonicalAad(),
                    envelope.ciphertext(),
                    envelope.tag());
            events.add("adapter-returned");

            assertArrayEquals(expectedPlaintext, plaintext);
            assertEquals(
                    List.of("provisional-update", "final-authenticated", "adapter-returned"),
                    events);
            Arrays.fill(plaintext, (byte) 0);
            verifyAuthenticationFailureWithProvisionalOutput(
                    custody, keyHandle, envelope, expectedPlaintext);
            verifyProviderOutputShapes(custody, keyHandle, envelope, expectedPlaintext);
            verifyRuntimeProviderFailuresAreNormalized(custody, keyHandle, envelope);
            verifyJcaFactoryFailureIsNormalized(custody, keyHandle, envelope);
        } catch (GeneralSecurityException failure) {
            throw new AssertionError("Cannot configure provisional JCA cipher probe", failure);
        }
    }

    private static void verifyProviderOutputShapes(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope,
            byte[] expectedPlaintext) throws GeneralSecurityException {
        int split = Math.min(4, expectedPlaintext.length);
        verifyOutputShape(
                custody,
                keyHandle,
                envelope,
                null,
                expectedPlaintext.clone(),
                true);
        verifyOutputShape(
                custody,
                keyHandle,
                envelope,
                Arrays.copyOfRange(expectedPlaintext, 0, split),
                Arrays.copyOfRange(expectedPlaintext, split, expectedPlaintext.length),
                true);
        verifyOutputShape(
                custody,
                keyHandle,
                envelope,
                expectedPlaintext.clone(),
                null,
                true);
        verifyOutputShape(custody, keyHandle, envelope, null, null, false);
        byte[] wrongLength = new byte[expectedPlaintext.length + 1];
        Arrays.fill(wrongLength, (byte) 0x5a);
        verifyOutputShape(
                custody,
                keyHandle,
                envelope,
                wrongLength,
                new byte[0],
                false);
    }

    private static void verifyOutputShape(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope,
            byte[] provisional,
            byte[] finalOutput,
            boolean successful) throws GeneralSecurityException {
        Cipher shapeCipher = mock(Cipher.class);
        when(shapeCipher.update(any(byte[].class), anyInt(), anyInt()))
                .thenReturn(provisional);
        when(shapeCipher.doFinal(any(byte[].class), anyInt(), anyInt()))
                .thenReturn(finalOutput);
        RestrictedLocalJcaAesGcmDecryptionAdapter adapter =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody, () -> shapeCipher);

        if (successful) {
            byte[] expected = join(provisional, finalOutput);
            byte[] plaintext = adapter.decrypt(
                    keyHandle,
                    KmsEncryptionScheme.AES_256_GCM,
                    envelope.nonce(),
                    envelope.canonicalAad(),
                    envelope.ciphertext(),
                    envelope.tag());
            assertArrayEquals(expected, plaintext);
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(plaintext, (byte) 0);
        } else {
            DecryptionFailedException failure = assertThrows(
                    DecryptionFailedException.class,
                    () -> adapter.decrypt(
                            keyHandle,
                            KmsEncryptionScheme.AES_256_GCM,
                            envelope.nonce(),
                            envelope.canonicalAad(),
                            envelope.ciphertext(),
                            envelope.tag()));
            assertNormalized(failure);
        }
        assertCleared(provisional);
        assertCleared(finalOutput);
    }

    private static void verifyRuntimeProviderFailuresAreNormalized(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope) throws GeneralSecurityException {
        Cipher runtimeFailure = mock(Cipher.class);
        when(runtimeFailure.update(any(byte[].class), anyInt(), anyInt()))
                .thenThrow(new IllegalStateException("PRIVATE_PROVIDER_RUNTIME_DETAIL"));
        RestrictedLocalJcaAesGcmDecryptionAdapter throwingAdapter =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody, () -> runtimeFailure);
        DecryptionFailedException runtime = assertThrows(
                DecryptionFailedException.class,
                () -> throwingAdapter.decrypt(
                        keyHandle,
                        KmsEncryptionScheme.AES_256_GCM,
                        envelope.nonce(),
                        envelope.canonicalAad(),
                        envelope.ciphertext(),
                        envelope.tag()));
        assertNormalized(runtime);

        RestrictedLocalJcaAesGcmDecryptionAdapter nullCipherAdapter =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(custody, () -> null);
        DecryptionFailedException nullCipher = assertThrows(
                DecryptionFailedException.class,
                () -> nullCipherAdapter.decrypt(
                        keyHandle,
                        KmsEncryptionScheme.AES_256_GCM,
                        envelope.nonce(),
                        envelope.canonicalAad(),
                        envelope.ciphertext(),
                        envelope.tag()));
        assertNormalized(nullCipher);
    }

    private static byte[] join(byte[] first, byte[] second) {
        int firstLength = first == null ? 0 : first.length;
        int secondLength = second == null ? 0 : second.length;
        byte[] joined = new byte[firstLength + secondLength];
        if (firstLength != 0) {
            System.arraycopy(first, 0, joined, 0, firstLength);
        }
        if (secondLength != 0) {
            System.arraycopy(second, 0, joined, firstLength, secondLength);
        }
        return joined;
    }

    private static void assertCleared(byte[] value) {
        if (value != null) {
            assertArrayEquals(new byte[value.length], value);
        }
    }

    private static void verifyAuthenticationFailureWithProvisionalOutput(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope,
            byte[] expectedPlaintext) throws GeneralSecurityException {
        List<String> events = new ArrayList<>();
        byte[] provisional = expectedPlaintext.clone();
        Cipher authenticationFailure = mock(Cipher.class);
        when(authenticationFailure.update(any(byte[].class), anyInt(), anyInt()))
                .thenAnswer(invocation -> {
                    events.add("provisional-update-contained");
                    return provisional;
                });
        when(authenticationFailure.doFinal(any(byte[].class), anyInt(), anyInt()))
                .thenAnswer(invocation -> {
                    events.add("final-authentication-failed");
                    throw new AEADBadTagException("PRIVATE_PROVIDER_AUTHENTICATION_DETAIL");
                });
        RestrictedLocalJcaAesGcmDecryptionAdapter adapter =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(
                        custody, () -> authenticationFailure);

        DecryptionFailedException failure = assertThrows(
                DecryptionFailedException.class,
                () -> adapter.decrypt(
                        keyHandle,
                        KmsEncryptionScheme.AES_256_GCM,
                        envelope.nonce(),
                        envelope.canonicalAad(),
                        envelope.ciphertext(),
                        envelope.tag()));

        assertNormalized(failure);
        assertEquals(
                List.of("provisional-update-contained", "final-authentication-failed"),
                events);
        assertArrayEquals(new byte[expectedPlaintext.length], provisional);
    }

    private static void verifyJcaFactoryFailureIsNormalized(
            PlainFileKeyStoreAdapter custody,
            KeyHandle keyHandle,
            MagraeadEnvelope envelope) {
        RestrictedLocalJcaAesGcmDecryptionAdapter adapter =
                new RestrictedLocalJcaAesGcmDecryptionAdapter(
                        custody,
                        () -> {
                            throw new GeneralSecurityException(
                                    "PRIVATE_JCA_PROVIDER_DISCOVERY_DETAIL");
                        });

        DecryptionFailedException failure = assertThrows(
                DecryptionFailedException.class,
                () -> adapter.decrypt(
                        keyHandle,
                        KmsEncryptionScheme.AES_256_GCM,
                        envelope.nonce(),
                        envelope.canonicalAad(),
                        envelope.ciphertext(),
                        envelope.tag()));

        assertNormalized(failure);
    }

    private static void assertNormalized(DecryptionFailedException failure) {
        assertEquals(DecryptionFailedException.CODE, failure.code());
        assertEquals("Decryption failed", failure.getMessage());
        assertEquals(null, failure.getCause());
    }
}
