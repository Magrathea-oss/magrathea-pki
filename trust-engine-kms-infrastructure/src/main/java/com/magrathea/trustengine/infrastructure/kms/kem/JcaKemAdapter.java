package com.magrathea.trustengine.infrastructure.kms.kem;

import com.magrathea.trustengine.application.kms.kem.KemException;
import com.magrathea.trustengine.application.kms.kem.KemProviderPort;
import com.magrathea.trustengine.application.kms.kem.KemSecret;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaPostQuantumKeyProvider;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.security.GeneralSecurityException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.SecretKey;

/** Bouncy Castle ML-KEM adapter using the JDK KEM API on Java 21. */
public final class JcaKemAdapter implements KemProviderPort {
    private final PlainFileKeyStoreAdapter custody;

    public JcaKemAdapter(PlainFileKeyStoreAdapter custody) {
        this.custody = custody;
    }

    @Override
    public Encapsulation encapsulate(KmsKeyAlgorithm algorithm, byte[] publicKeyInfo) {
        try {
            var key = JcaPostQuantumKeyProvider.keyFactory(algorithm)
                    .generatePublic(new X509EncodedKeySpec(publicKeyInfo));
            var output = JcaPostQuantumKeyProvider.kem().newEncapsulator(key).encapsulate();
            return new Encapsulation(output.encapsulation(), secret(output.key()));
        } catch (GeneralSecurityException failure) {
            throw new KemException(KemException.Reason.PROVIDER_UNAVAILABLE);
        }
    }

    @Override
    public KemSecret decapsulate(KeyHandle key, KmsKeyAlgorithm algorithm, byte[] encapsulation) {
        try {
            var privateKey = custody.loadPostQuantumPrivateKey(key, algorithm);
            return secret(JcaPostQuantumKeyProvider.kem().newDecapsulator(privateKey).decapsulate(encapsulation));
        } catch (GeneralSecurityException failure) {
            throw new KemException(KemException.Reason.PROVIDER_UNAVAILABLE);
        }
    }

    private static KemSecret secret(SecretKey secret) {
        var bytes = secret.getEncoded();
        try {
            return new KemSecret(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
