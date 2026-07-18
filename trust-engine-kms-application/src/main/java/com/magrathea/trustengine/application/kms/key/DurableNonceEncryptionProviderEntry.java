package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/**
 * Reserves a durable MAGNONCE value after AES admission and before encryption-provider entry.
 *
 * <p>DECRYPT delegates directly and never consults or changes the encryption allocator. This class
 * performs no encryption or decryption and makes no JCA, envelope, or plaintext-release claim.</p>
 *
 * <p>Traceability: UC-KMS-NONCE-ALLOCATION, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class DurableNonceEncryptionProviderEntry implements AesProviderEntryPort {
    private final RecoverableKeyCustodyPort custody;
    private final MagnonceAuthorityPort authority;
    private final NonceAwareEncryptionProviderEntryPort encryptionProvider;
    private final AesProviderEntryPort decryptionProvider;

    public DurableNonceEncryptionProviderEntry(
            RecoverableKeyCustodyPort custody,
            MagnonceAuthorityPort authority,
            NonceAwareEncryptionProviderEntryPort encryptionProvider,
            AesProviderEntryPort decryptionProvider) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.authority = Objects.requireNonNull(authority, "authority");
        this.encryptionProvider = Objects.requireNonNull(encryptionProvider, "encryptionProvider");
        this.decryptionProvider = Objects.requireNonNull(decryptionProvider, "decryptionProvider");
    }

    @Override
    public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme = Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        RecoveredCustodiedKey recovered = recoverExact(exactHandle);
        RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                .orElseThrow(EncryptionNonceAllocationFailureException::new);
        MagnonceAuthorityPort.Reservation reservation = authority.reserve(exactHandle, context);
        encryptionProvider.enterEncrypt(exactHandle, exactScheme, reservation.nonce());
    }

    @Override
    public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        decryptionProvider.enterDecrypt(
                Objects.requireNonNull(keyHandle, "keyHandle"),
                Objects.requireNonNull(encryptionScheme, "encryptionScheme"));
    }

    private RecoveredCustodiedKey recoverExact(KeyHandle keyHandle) {
        RecoveredCustodiedKey recovered;
        try {
            recovered = Objects.requireNonNull(
                    custody.recoverCommitted(keyHandle), "recoveredKey");
        } catch (EncryptionNonceAllocationFailureException failure) {
            throw failure;
        } catch (RuntimeException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        }
        if (!keyHandle.equals(recovered.keyHandle())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        return recovered;
    }
}
