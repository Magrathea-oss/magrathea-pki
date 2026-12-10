package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.PrehashedSigningProviderPort;
import com.magrathea.trustengine.application.kms.signing.Sha256PrehashedDigest;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.util.Objects;

/** JCA-backed outbound adapter for raw ECDSA signing of an application-validated SHA-256 digest. */
public final class JcaPrehashedSigningAdapter implements PrehashedSigningProviderPort {
    private final PlainFileKeyStoreAdapter keyStore;

    public JcaPrehashedSigningAdapter(PlainFileKeyStoreAdapter keyStore) {
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
    }

    @Override
    public byte[] signPrehashed(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            Sha256PrehashedDigest digest) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(digest, "digest");
        try {
            Signature signer = Signature.getInstance(rawJcaName(algorithm));
            signer.initSign(keyStore.loadEcPrivateKey(keyHandle));
            signer.update(digest.bytes());
            return signer.sign();
        } catch (GeneralSecurityException failure) {
            throw new PrehashedSigningFailure("Prehashed signing provider operation failed", failure);
        }
    }

    private static String rawJcaName(ContentSigningAlgorithm algorithm) throws GeneralSecurityException {
        return switch (algorithm) {
            case SHA_256_WITH_ECDSA -> "NONEwithECDSA";
            default -> throw new GeneralSecurityException("This signature suite requires original content");
        };
    }
}
