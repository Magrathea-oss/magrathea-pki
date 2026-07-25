package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.SigningProviderFailureException;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.Objects;

/** JCA-backed outbound adapter for provider-neutral content signing. */
public final class JcaContentSigningAdapter implements ContentSigningProviderPort {
    private final PlainFileKeyStoreAdapter keyStore;

    public JcaContentSigningAdapter(PlainFileKeyStoreAdapter keyStore) {
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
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
            Signature signer = Signature.getInstance(jcaName(algorithm));
            signer.initSign(keyStore.loadEcPrivateKey(keyHandle));
            signer.update(content);
            return signer.sign();
        } catch (GeneralSecurityException failure) {
            throw new SigningProviderFailureException();
        }
    }

    private static String jcaName(ContentSigningAlgorithm algorithm) {
        return switch (algorithm) {
            case SHA_256_WITH_ECDSA -> "SHA256withECDSA";
        };
    }
}
