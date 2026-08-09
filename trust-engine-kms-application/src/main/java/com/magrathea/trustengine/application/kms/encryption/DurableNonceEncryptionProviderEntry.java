package com.magrathea.trustengine.application.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Objects;

import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
/**
 * Owns the required lifecycle lease and reserves a durable Nonce Authority v1 value before
 * provider entry.
 *
 * <p>The lease spans custody recovery, reservation, and provider termination for ENCRYPT, and the
 * complete provider invocation for DECRYPT. DECRYPT never consults or changes the encryption
 * allocator. This class performs no cryptography and makes no JCA, envelope, or plaintext-release
 * claim.</p>
 *
 * <p>Traceability: UC-KMS-NONCE-ALLOCATION, REQ-KMS-ENCRYPTION-005; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class DurableNonceEncryptionProviderEntry
        implements LifecycleAdmittedAesProviderEntryPort {
    private final KeyUseAdmissionPort admissionPort;
    private final RecoverableKeyCustodyPort custody;
    private final NonceAuthorityPort authority;
    private final NonceAwareEncryptionProviderEntryPort encryptionProvider;
    private final AesProviderEntryPort decryptionProvider;

    public DurableNonceEncryptionProviderEntry(
            KeyUseAdmissionPort admissionPort,
            RecoverableKeyCustodyPort custody,
            NonceAuthorityPort authority,
            NonceAwareEncryptionProviderEntryPort encryptionProvider,
            AesProviderEntryPort decryptionProvider) {
        this.admissionPort = Objects.requireNonNull(admissionPort, "admissionPort");
        this.custody = Objects.requireNonNull(custody, "custody");
        this.authority = Objects.requireNonNull(authority, "authority");
        this.encryptionProvider = Objects.requireNonNull(encryptionProvider, "encryptionProvider");
        this.decryptionProvider = Objects.requireNonNull(decryptionProvider, "decryptionProvider");
    }

    @Override
    public KeyUseAdmissionPort keyUseAdmissionPort() {
        return admissionPort;
    }

    @Override
    public void enterEncrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme = Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        try (KeyUseAdmissionPort.Admission ignored =
                admissionPort.admitCryptographicUse(exactHandle)) {
            RecoveredCustodiedKey recovered = recoverExact(exactHandle);
            RecoveredSecretCustodyContext context = recovered.secretCustodyContext()
                    .orElseThrow(EncryptionNonceAllocationFailureException::new);
            NonceAuthorityPort.Reservation reservation = authority.reserve(exactHandle, context);
            encryptionProvider.enterEncrypt(exactHandle, exactScheme, reservation.nonce());
        }
    }

    @Override
    public void enterDecrypt(KeyHandle keyHandle, KmsEncryptionScheme encryptionScheme) {
        KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
        KmsEncryptionScheme exactScheme = Objects.requireNonNull(encryptionScheme, "encryptionScheme");
        try (KeyUseAdmissionPort.Admission ignored =
                admissionPort.admitCryptographicUse(exactHandle)) {
            decryptionProvider.enterDecrypt(exactHandle, exactScheme);
        }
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
