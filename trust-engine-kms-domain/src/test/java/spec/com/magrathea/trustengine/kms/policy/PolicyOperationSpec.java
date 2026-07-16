package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyOperation;

import java.lang.reflect.InvocationTargetException;
import java.util.Set;

public class PolicyOperationSpec extends PolicyOperationSpecSupport {
    /**
     * ADR 0012/0013; REQ-KMS-KEY-POLICY-001/002/005 and REQ-KMS-ENCRYPTION-003
     */
    public void it_defines_the_closed_provider_neutral_policy_operation_and_effect_vocabulary() {
        shouldBeAnEnum();

        shouldEqual(Set.of(PolicyOperation.values()), Set.of(
                PolicyOperation.SIGN_CONTENT,
                PolicyOperation.SIGN_PREHASHED,
                PolicyOperation.ENCRYPT,
                PolicyOperation.DECRYPT));
        shouldEqual(PolicyOperation.SIGN_CONTENT.wireToken(), "SIGN_CONTENT");
        shouldEqual(PolicyOperation.SIGN_PREHASHED.wireToken(), "SIGN_PREHASHED");
        shouldEqual(PolicyOperation.ENCRYPT.wireToken(), "ENCRYPT");
        shouldEqual(PolicyOperation.DECRYPT.wireToken(), "DECRYPT");
        shouldEqual(PolicyOperation.fromWireToken("SIGN_CONTENT"), PolicyOperation.SIGN_CONTENT);
        shouldEqual(PolicyOperation.fromWireToken("SIGN_PREHASHED"), PolicyOperation.SIGN_PREHASHED);
        shouldEqual(PolicyOperation.fromWireToken("ENCRYPT"), PolicyOperation.ENCRYPT);
        shouldEqual(PolicyOperation.fromWireToken("DECRYPT"), PolicyOperation.DECRYPT);

        shouldEqual(Set.of(PolicyEffect.values()), Set.of(PolicyEffect.ALLOW, PolicyEffect.DENY));
        shouldEqual(PolicyEffect.ALLOW.wireToken(), "ALLOW");
        shouldEqual(PolicyEffect.DENY.wireToken(), "DENY");
        shouldEqual(PolicyEffect.fromWireToken("ALLOW"), PolicyEffect.ALLOW);
        shouldEqual(PolicyEffect.fromWireToken("DENY"), PolicyEffect.DENY);

        String[] invalidOperations = {
                null, "", " ", "sign_content", "Sign_Content", " SIGN_CONTENT", "SIGN_CONTENT ",
                "SIGN", "ENCRYPT_DECRYPT", "HSM", "SOFTWARE", "PKCS11", "SHA256withECDSA",
                "Cipher.ENCRYPT_MODE", "CKA_ENCRYPT", "SunJCE"
        };
        for (String invalidOperation : invalidOperations) {
            assertInvalidOperation(invalidOperation);
        }

        String[] invalidEffects = {
                null, "", " ", "allow", "Allow", " ALLOW", "ALLOW ",
                "APPROVE", "REQUIRE_APPROVAL", "HSM", "SOFTWARE", "PKCS11"
        };
        for (String invalidEffect : invalidEffects) {
            assertInvalidEffect(invalidEffect);
        }
    }

    private void assertInvalidOperation(String invalidWireToken) {
        assertInvalid(
                () -> PolicyOperation.fromWireToken(invalidWireToken),
                "com.magrathea.trustengine.kms.policy.InvalidPolicyOperationException",
                "INVALID_POLICY_OPERATION",
                "PolicyOperation wire token must be exactly SIGN_CONTENT, SIGN_PREHASHED, ENCRYPT, or DECRYPT");
    }

    private void assertInvalidEffect(String invalidWireToken) {
        assertInvalid(
                () -> PolicyEffect.fromWireToken(invalidWireToken),
                "com.magrathea.trustengine.kms.policy.InvalidPolicyEffectException",
                "INVALID_POLICY_EFFECT",
                "PolicyEffect wire token must be exactly ALLOW or DENY");
    }

    private void assertInvalid(
            Runnable conversion,
            String expectedType,
            String expectedCode,
            String expectedMessage) {
        try {
            conversion.run();
            throw new AssertionError("Expected a non-canonical policy vocabulary token to be rejected");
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
            throw new AssertionError("Expected a stable typed policy vocabulary failure", reflectionFailure);
        }
    }
}
