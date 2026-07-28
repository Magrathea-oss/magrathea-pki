package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyOperation;

import java.lang.reflect.InvocationTargetException;
import java.util.Optional;
import java.util.Set;

public class KmsEncryptionSchemeSpec extends KmsEncryptionSchemeSpecSupport {
    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-001/003 — features/kms/key-encryption.feature
     */
    public void it_defines_the_closed_provider_neutral_aes_vocabulary_without_aliases() {
        shouldBeAnEnum();

        shouldEqual(Set.of(KmsKeyAlgorithm.values()),
                Set.of(KmsKeyAlgorithm.RSA_2048, KmsKeyAlgorithm.RSA_4096,
                        KmsKeyAlgorithm.EC_P256, KmsKeyAlgorithm.EC_P384, KmsKeyAlgorithm.EC_P521,
                        KmsKeyAlgorithm.AES_256));
        shouldEqual(KmsKeyAlgorithm.RSA_2048.wireToken(), "RSA_2048");
        shouldEqual(KmsKeyAlgorithm.RSA_4096.wireToken(), "RSA_4096");
        shouldEqual(KmsKeyAlgorithm.EC_P256.wireToken(), "EC_P256");
        shouldEqual(KmsKeyAlgorithm.EC_P384.wireToken(), "EC_P384");
        shouldEqual(KmsKeyAlgorithm.EC_P521.wireToken(), "EC_P521");
        shouldEqual(KmsKeyAlgorithm.AES_256.wireToken(), "AES_256");
        shouldEqual(KmsKeyAlgorithm.findByWireToken("RSA_2048"), Optional.of(KmsKeyAlgorithm.RSA_2048));
        shouldEqual(KmsKeyAlgorithm.findByWireToken("RSA_4096"), Optional.of(KmsKeyAlgorithm.RSA_4096));
        shouldEqual(KmsKeyAlgorithm.findByWireToken("EC_P256"), Optional.of(KmsKeyAlgorithm.EC_P256));
        shouldEqual(KmsKeyAlgorithm.findByWireToken("EC_P384"), Optional.of(KmsKeyAlgorithm.EC_P384));
        shouldEqual(KmsKeyAlgorithm.findByWireToken("EC_P521"), Optional.of(KmsKeyAlgorithm.EC_P521));
        shouldEqual(KmsKeyAlgorithm.findByWireToken("AES_256"), Optional.of(KmsKeyAlgorithm.AES_256));

        shouldEqual(Set.of(KmsKeyUsage.values()),
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE, KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT));
        shouldEqual(KmsKeyUsage.SIGN.wireToken(), "SIGN");
        shouldEqual(KmsKeyUsage.VERIFY_SIGNATURE.wireToken(), "VERIFY_SIGNATURE");
        shouldEqual(KmsKeyUsage.ENCRYPT.wireToken(), "ENCRYPT");
        shouldEqual(KmsKeyUsage.DECRYPT.wireToken(), "DECRYPT");
        shouldEqual(KmsKeyUsage.findByWireToken("SIGN"), Optional.of(KmsKeyUsage.SIGN));
        shouldEqual(KmsKeyUsage.findByWireToken("VERIFY_SIGNATURE"), Optional.of(KmsKeyUsage.VERIFY_SIGNATURE));
        shouldEqual(KmsKeyUsage.findByWireToken("ENCRYPT"), Optional.of(KmsKeyUsage.ENCRYPT));
        shouldEqual(KmsKeyUsage.findByWireToken("DECRYPT"), Optional.of(KmsKeyUsage.DECRYPT));

        shouldEqual(Set.of(PolicyOperation.values()), Set.of(
                PolicyOperation.SIGN_CONTENT,
                PolicyOperation.SIGN_PREHASHED,
                PolicyOperation.ENCRYPT,
                PolicyOperation.DECRYPT));
        assertPolicyOperation("SIGN_CONTENT", PolicyOperation.SIGN_CONTENT);
        assertPolicyOperation("SIGN_PREHASHED", PolicyOperation.SIGN_PREHASHED);
        assertPolicyOperation("ENCRYPT", PolicyOperation.ENCRYPT);
        assertPolicyOperation("DECRYPT", PolicyOperation.DECRYPT);

        shouldEqual(Set.of(KmsEncryptionScheme.values()), Set.of(KmsEncryptionScheme.AES_256_GCM));
        shouldEqual(KmsEncryptionScheme.AES_256_GCM.wireToken(), "AES_256_GCM");
        shouldEqual(KmsEncryptionScheme.fromWireToken("AES_256_GCM"), KmsEncryptionScheme.AES_256_GCM);

        assertOptionalRejections();
        assertTypedRejections();
    }

    private void assertPolicyOperation(String wireToken, PolicyOperation expected) {
        shouldEqual(expected.wireToken(), wireToken);
        shouldEqual(PolicyOperation.fromWireToken(wireToken), expected);
    }

    private void assertOptionalRejections() {
        String[] invalidAlgorithms = {
                null, "", " ", "aes_256", "Aes_256", " AES_256", "AES_256 ",
                "AES_256_GCM", "AES/GCM/NoPadding", "CKM_AES_GCM", "PKCS11", "SunJCE"
        };
        for (String invalid : invalidAlgorithms) {
            shouldEqual(KmsKeyAlgorithm.findByWireToken(invalid), Optional.empty());
        }

        String[] invalidUsages = {
                null, "", " ", "encrypt", "Encrypt", " ENCRYPT", "ENCRYPT ",
                "ENCRYPT_DECRYPT", "Cipher.ENCRYPT_MODE", "CKA_ENCRYPT", "PKCS11", "SunJCE"
        };
        for (String invalid : invalidUsages) {
            shouldEqual(KmsKeyUsage.findByWireToken(invalid), Optional.empty());
        }
    }

    private void assertTypedRejections() {
        String[] invalidOperations = {
                null, "", " ", "encrypt", "Encrypt", " ENCRYPT", "ENCRYPT ",
                "ENCRYPT_DECRYPT", "Cipher.ENCRYPT_MODE", "CKA_ENCRYPT", "PKCS11", "SunJCE"
        };
        for (String invalid : invalidOperations) {
            assertInvalid(
                    () -> PolicyOperation.fromWireToken(invalid),
                    "com.magrathea.trustengine.kms.policy.InvalidPolicyOperationException",
                    "INVALID_POLICY_OPERATION",
                    "PolicyOperation wire token must be exactly SIGN_CONTENT, SIGN_PREHASHED, ENCRYPT, or DECRYPT");
        }

        String[] invalidSchemes = {
                null, "", " ", "aes_256_gcm", "Aes_256_Gcm", " AES_256_GCM", "AES_256_GCM ",
                "AES_256", "AES_128_GCM", "AES/GCM/NoPadding", "CKM_AES_GCM", "PKCS11", "SunJCE"
        };
        for (String invalid : invalidSchemes) {
            assertInvalid(
                    () -> KmsEncryptionScheme.fromWireToken(invalid),
                    "com.magrathea.trustengine.kms.encryption.InvalidKmsEncryptionSchemeException",
                    "INVALID_KMS_ENCRYPTION_SCHEME",
                    "KmsEncryptionScheme wire token must be exactly AES_256_GCM");
        }
    }

    private void assertInvalid(
            Runnable conversion,
            String expectedType,
            String expectedCode,
            String expectedMessage) {
        try {
            conversion.run();
            throw new AssertionError("Expected a non-canonical AES vocabulary token to be rejected");
        } catch (IllegalArgumentException invalidVocabulary) {
            shouldEqual(invalidVocabulary.getClass().getName(), expectedType);
            shouldEqual(readCode(invalidVocabulary), expectedCode);
            shouldEqual(invalidVocabulary.getMessage(), expectedMessage);
        }
    }

    private String readCode(IllegalArgumentException invalidVocabulary) {
        try {
            return (String) invalidVocabulary.getClass().getMethod("code").invoke(invalidVocabulary);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed AES vocabulary failure", reflectionFailure);
        }
    }
}
