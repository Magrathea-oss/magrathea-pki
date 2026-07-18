package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

/**
 * Hands an encryption request to a nonce-aware provider boundary only after durable reservation.
 *
 * <p>Traceability: UC-KMS-NONCE-ALLOCATION, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class DurableNonceEncryptionProviderEntry implements AesProviderEntryPort {
    private final RecoverableKeyCustodyPort custody;
    private final NonceReservationPort reservations;
    private final NonceAwareEncryptionProviderEntryPort encryptionProvider;
    private final AesProviderEntryPort decryptionProvider;

    public DurableNonceEncryptionProviderEntry(
            RecoverableKeyCustodyPort custody,
            NonceReservationPort reservations,
            NonceAwareEncryptionProviderEntryPort encryptionProvider,
            AesProviderEntryPort decryptionProvider) {
        this.custody = Objects.requireNonNull(custody, "custody");
        this.reservations = Objects.requireNonNull(reservations, "reservations");
        this.encryptionProvider = Objects.requireNonNull(encryptionProvider, "encryptionProvider");
        this.decryptionProvider = Objects.requireNonNull(decryptionProvider, "decryptionProvider");
    }

    @Override
    public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme = Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        RecoveredCustodiedKey recovered = Objects.requireNonNull(
                custody.recoverCommitted(exactHandle), "recoveredKey");
        if (!exactHandle.equals(recovered.keyHandle())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                .orElseThrow(EncryptionNonceAllocationFailureException::new);
        NonceReservationPort.Reservation reservation = reservations.reserve(exactHandle, context);
        encryptionProvider.enterEncrypt(exactHandle, exactScheme, reservation.nonce());
    }

    @Override
    public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        decryptionProvider.enterDecrypt(keyHandle, encryptionScheme);
    }
}
