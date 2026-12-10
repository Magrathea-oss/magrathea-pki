package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Optional;
import javax.crypto.KEM;
import org.bouncycastle.jcajce.interfaces.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Explicit provider bindings for the pure post-quantum suites admitted by restricted KMS custody. */
public final class JcaPostQuantumKeyProvider {
    private static final BouncyCastleProvider PROVIDER = new BouncyCastleProvider();

    private JcaPostQuantumKeyProvider() {}

    public static boolean supports(KmsKeyAlgorithm algorithm) {
        return name(algorithm).isPresent();
    }

    private static Optional<String> name(KmsKeyAlgorithm algorithm) {
        return Optional.ofNullable(switch (algorithm) {
            case ML_DSA_44 -> "ML-DSA-44";
            case ML_DSA_65 -> "ML-DSA-65";
            case ML_DSA_87 -> "ML-DSA-87";
            case SLH_DSA_SHA2_128S -> "SLH-DSA-SHA2-128s";
            case SLH_DSA_SHA2_128F -> "SLH-DSA-SHA2-128f";
            case SLH_DSA_SHA2_192S -> "SLH-DSA-SHA2-192s";
            case SLH_DSA_SHA2_192F -> "SLH-DSA-SHA2-192f";
            case SLH_DSA_SHA2_256S -> "SLH-DSA-SHA2-256s";
            case SLH_DSA_SHA2_256F -> "SLH-DSA-SHA2-256f";
            case SLH_DSA_SHAKE_128S -> "SLH-DSA-SHAKE-128s";
            case SLH_DSA_SHAKE_128F -> "SLH-DSA-SHAKE-128f";
            case SLH_DSA_SHAKE_192S -> "SLH-DSA-SHAKE-192s";
            case SLH_DSA_SHAKE_192F -> "SLH-DSA-SHAKE-192f";
            case SLH_DSA_SHAKE_256S -> "SLH-DSA-SHAKE-256s";
            case SLH_DSA_SHAKE_256F -> "SLH-DSA-SHAKE-256f";
            case ML_KEM_512 -> "ML-KEM-512";
            case ML_KEM_768 -> "ML-KEM-768";
            case ML_KEM_1024 -> "ML-KEM-1024";
            default -> null;
        });
    }

    public static KeyPair generate(KmsKeyAlgorithm algorithm) throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(providerName(algorithm), PROVIDER).generateKeyPair();
    }

    public static KeyFactory keyFactory(KmsKeyAlgorithm algorithm) throws GeneralSecurityException {
        return KeyFactory.getInstance(providerName(algorithm), PROVIDER);
    }

    public static PrivateKey decodePrivate(KmsKeyAlgorithm algorithm, byte[] encoded) throws GeneralSecurityException {
        return keyFactory(algorithm).generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }

    public static byte[] publicKeyInfo(PrivateKey key) throws GeneralSecurityException {
        return switch (key) {
            case MLDSAPrivateKey mlDsa -> mlDsa.getPublicKey().getEncoded();
            case SLHDSAPrivateKey slhDsa -> slhDsa.getPublicKey().getEncoded();
            case MLKEMPrivateKey mlKem -> mlKem.getPublicKey().getEncoded();
            default -> throw new InvalidKeyException("Unsupported post-quantum private-key type");
        };
    }

    public static Signature signature(KmsKeyAlgorithm algorithm) throws GeneralSecurityException {
        return Signature.getInstance(providerName(algorithm), PROVIDER);
    }

    public static KEM kem() throws GeneralSecurityException {
        return KEM.getInstance("ML-KEM", PROVIDER);
    }

    private static String providerName(KmsKeyAlgorithm algorithm) throws GeneralSecurityException {
        return name(algorithm).orElseThrow(() -> new NoSuchAlgorithmException("Unsupported post-quantum key algorithm"));
    }
}
