package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.AesOperationFailureCode;

import java.lang.reflect.InvocationTargetException;
import java.util.Set;

public class AesOperationFailureCodeSpec extends AesOperationFailureCodeSpecSupport {
    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-004/005/006/007 — features/kms/key-encryption.feature
     */
    public void it_defines_only_exact_provider_neutral_aes_failure_codes() {
        shouldBeAnEnum();

        shouldEqual(Set.of(AesOperationFailureCode.values()), Set.of(
                AesOperationFailureCode.DECRYPTION_FAILED,
                AesOperationFailureCode.ENCRYPTION_NONCE_ALLOCATION_FAILURE,
                AesOperationFailureCode.ENCRYPTION_NONCE_EXHAUSTED,
                AesOperationFailureCode.ENCRYPTION_AUDIT_COMMIT_FAILURE,
                AesOperationFailureCode.DECRYPTION_AUDIT_COMMIT_FAILURE));

        for (AesOperationFailureCode code : AesOperationFailureCode.values()) {
            shouldEqual(code.wireToken(), code.name());
            shouldEqual(AesOperationFailureCode.fromWireToken(code.name()), code);
        }

        String[] invalidTokens = {
                null, "", " ", "decryption_failed", "Decryption_Failed",
                " DECRYPTION_FAILED", "DECRYPTION_FAILED ", "UNKNOWN",
                "AEADBadTagException", "AES/GCM/NoPadding", "CKR_ENCRYPTED_DATA_INVALID",
                "CKM_AES_GCM", "PKCS11", "SunJCE"
        };
        for (String invalidToken : invalidTokens) {
            assertInvalid(invalidToken);
        }
    }

    private void assertInvalid(String invalidToken) {
        try {
            AesOperationFailureCode.fromWireToken(invalidToken);
            throw new AssertionError("Expected a non-canonical AES failure code to be rejected");
        } catch (IllegalArgumentException invalidCode) {
            shouldEqual(
                    invalidCode.getClass().getName(),
                    "com.magrathea.trustengine.kms.encryption.InvalidAesOperationFailureCodeException");
            shouldEqual(readCode(invalidCode), "INVALID_AES_OPERATION_FAILURE_CODE");
            shouldEqual(
                    invalidCode.getMessage(),
                    "AesOperationFailureCode wire token must be one of the defined exact values");
        }
    }

    private String readCode(IllegalArgumentException invalidCode) {
        try {
            return (String) invalidCode.getClass().getMethod("code").invoke(invalidCode);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed AES failure-code error", reflectionFailure);
        }
    }
}
