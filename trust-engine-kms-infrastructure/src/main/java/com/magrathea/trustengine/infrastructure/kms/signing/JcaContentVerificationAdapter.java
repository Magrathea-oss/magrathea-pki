package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationProviderPort;
import com.magrathea.trustengine.application.kms.signing.ContentVerificationResult;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;

/** JCA-backed outbound adapter for provider-neutral content-signature verification. */
public final class JcaContentVerificationAdapter implements ContentVerificationProviderPort {
    private final RecoverableKeyCustodyPort keyStore;

    public JcaContentVerificationAdapter(RecoverableKeyCustodyPort keyStore) {
        this.keyStore = Objects.requireNonNull(keyStore, "keyStore");
    }

    @Override
    public ContentVerificationResult verifyContent(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content,
            byte[] signature) {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(content, "content");
        Objects.requireNonNull(signature, "signature");
        try {
            var recoveredKey = keyStore.recoverCommitted(keyHandle);
            var exactKey = algorithm.exactKeyAlgorithm();
            var factory = exactKey.isEmpty() ? KeyFactory.getInstance("EC") : JcaPostQuantumKeyProvider.keyFactory(exactKey.orElseThrow());
            var publicKey = factory.generatePublic(new X509EncodedKeySpec(recoveredKey.subjectPublicKeyInfo()));
            Signature verifier = exactKey.isEmpty() ? Signature.getInstance("SHA256withECDSA")
                    : JcaPostQuantumKeyProvider.signature(exactKey.orElseThrow());
            verifier.initVerify(publicKey);
            verifier.update(content);
            return verifier.verify(signature)
                    ? ContentVerificationResult.VALID
                    : ContentVerificationResult.INVALID;
        } catch (GeneralSecurityException failure) {
            throw new ContentVerificationFailure(
                    "Content verification provider operation failed", failure);
        }
    }

}
