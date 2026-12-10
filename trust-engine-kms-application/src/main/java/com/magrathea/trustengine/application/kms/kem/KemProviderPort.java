package com.magrathea.trustengine.application.kms.kem;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

/** Performs FIPS 203 operations using the admitted managed identity. */
public interface KemProviderPort {
    Encapsulation encapsulate(KmsKeyAlgorithm algorithm, byte[] publicKeyInfo);

    KemSecret decapsulate(KeyHandle key, KmsKeyAlgorithm algorithm, byte[] encapsulation);

    record Encapsulation(byte[] ciphertext, KemSecret secret) implements AutoCloseable {
        public Encapsulation {
            ciphertext = ciphertext.clone();
        }

        @Override public byte[] ciphertext() { return ciphertext.clone(); }

        @Override public void close() { secret.close(); }
    }
}
