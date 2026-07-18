package com.magrathea.trustengine.nonceallocation;

import com.magrathea.trustengine.application.kms.key.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.key.NonceAwareEncryptionProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.key.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.key.MagnonceJournalAdapter;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/** Separate-process participant used only by REQ-KMS-ENCRYPTION-005 acceptance evidence. */
public final class MagnonceProcessParticipant {
    private MagnonceProcessParticipant() {
    }

    public static void main(String[] arguments) throws Exception {
        Path directory = Path.of(arguments[0]);
        KeyHandle handle = new KeyHandle(arguments[1]);
        NonceFixedField fixedField = new NonceFixedField(HexFormat.of().parseHex(arguments[2]));
        Path evidence = Path.of(arguments[3]);
        RecoveredSecretCustodyContext context = new RecoveredSecretCustodyContext(fixedField, 0L);
        RecoverableKeyCustodyPort custody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle requested) {
                return new RecoveredCustodiedKey(
                        handle, new byte[0], null, Optional.of(context));
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                throw new UnsupportedOperationException();
            }
        };
        NonceAwareEncryptionProviderEntryPort provider = (requested, scheme, nonce) -> {
            long counter = Integer.toUnsignedLong(
                    ((nonce[8] & 0xff) << 24)
                            | ((nonce[9] & 0xff) << 16)
                            | ((nonce[10] & 0xff) << 8)
                            | (nonce[11] & 0xff));
            try {
                Files.writeString(evidence, Long.toString(counter));
            } catch (java.io.IOException failure) {
                throw new IllegalStateException(failure);
            }
        };
        AesProviderEntryPort decryptOnly = new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle requested, KmsEncryptionScheme scheme) {
                throw new AssertionError("Unexpected legacy encrypt entry");
            }

            @Override
            public void enterDecrypt(KeyHandle requested, KmsEncryptionScheme scheme) {
                throw new AssertionError("Decrypt is outside this scenario");
            }
        };
        new DurableNonceEncryptionProviderEntry(
                        custody,
                        new MagnonceJournalAdapter(directory),
                        provider,
                        decryptOnly)
                .enterEncrypt(handle, KmsEncryptionScheme.AES_256_GCM);
    }
}
