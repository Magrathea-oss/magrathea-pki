package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.SigningProviderFailureException;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.Objects;

/** JCA-backed outbound adapter for provider-neutral content signing. */
public final class JcaContentSigningAdapter implements ContentSigningProviderPort {
    private final JcaSigningKeySource keys;

    public JcaContentSigningAdapter(PlainFileKeyStoreAdapter keyStore) {
        Objects.requireNonNull(keyStore, "keyStore");
        keys = (handle, algorithm) -> algorithm == KmsKeyAlgorithm.EC_P256
                ? keyStore.loadEcPrivateKey(handle) : keyStore.loadPostQuantumPrivateKey(handle, algorithm);
    }

    public JcaContentSigningAdapter(JcaSigningKeySource keys) {
        this.keys = Objects.requireNonNull(keys, "keys");
    }

    @Override
    public byte[] signContent(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(content, "content");
        try {
            var exactKey = algorithm.exactKeyAlgorithm();
            Signature signer = exactKey.isEmpty() ? Signature.getInstance("SHA256withECDSA")
                    : JcaPostQuantumKeyProvider.signature(exactKey.orElseThrow());
            signer.initSign(keys.loadSigningKey(keyHandle, exactKey.orElse(KmsKeyAlgorithm.EC_P256)));
            signer.update(content);
            return signer.sign();
        } catch (GeneralSecurityException failure) {
            throw new SigningProviderFailureException();
        }
    }

}
