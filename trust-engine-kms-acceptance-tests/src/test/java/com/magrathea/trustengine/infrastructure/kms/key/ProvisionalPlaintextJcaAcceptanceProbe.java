package com.magrathea.trustengine.infrastructure.kms.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagraeadEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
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
        } catch (GeneralSecurityException failure) {
            throw new AssertionError("Cannot configure provisional JCA cipher probe", failure);
        }
    }
}
