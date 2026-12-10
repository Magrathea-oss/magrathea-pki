package com.magrathea.trustengine.apiadapter.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Signature;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/** Test-local key registry that produces real ECDSA signatures for CA hierarchy scenarios. */
final class CaHierarchyTestSigningKeys {
    private final Map<String, KeyPair> keys = new ConcurrentHashMap<>();

    void register(String keyReference, KeyPair keyPair) {
        keys.put(Objects.requireNonNull(keyReference, "keyReference"),
                Objects.requireNonNull(keyPair, "keyPair"));
    }

    void clear() {
        keys.clear();
    }

    java.security.PublicKey publicKey(SigningKeyReference keyReference) {
        KeyPair keyPair = keys.get(Objects.requireNonNull(keyReference, "keyReference").value());
        if (keyPair == null) {
            throw new IllegalArgumentException("Unknown test signing key: " + keyReference.value());
        }
        return keyPair.getPublic();
    }

    byte[] sign(SigningKeyReference keyReference, byte[] tbsDer, String algorithm) {
        if (!"SHA-256-with-ECDSA".equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported test signing algorithm: " + algorithm);
        }
        KeyPair keyPair = keys.get(Objects.requireNonNull(keyReference, "keyReference").value());
        if (keyPair == null) {
            throw new IllegalArgumentException("Unknown test signing key: " + keyReference.value());
        }
        try {
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(keyPair.getPrivate());
            signer.update(Objects.requireNonNull(tbsDer, "tbsDer"));
            return signer.sign();
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Test ECDSA signing failed", failure);
        }
    }
}
