package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.PolicyVersion;

import java.lang.reflect.InvocationTargetException;

public class PolicyVersionSpec extends PolicyVersionSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002/005 — features/kms/key-policy.feature
     */
    public void it_is_a_positive_immutable_version_with_one_canonical_unsigned_decimal_wire_form() {
        long minimum = 1L;

        shouldBeARecord();
        beConstructedWith(minimum);
        value().shouldReturn(minimum);
        wireToken().shouldReturn("1");

        PolicyVersion first = new PolicyVersion(minimum);
        PolicyVersion maximum = new PolicyVersion(Long.MAX_VALUE);
        shouldEqual(first.value(), minimum);
        shouldEqual(first.wireToken(), "1");
        shouldEqual(maximum.wireToken(), "9223372036854775807");
        shouldEqual(PolicyVersion.fromWireToken("1"), first);
        shouldEqual(PolicyVersion.fromWireToken(maximum.wireToken()), maximum);
        shouldEqual(first, new PolicyVersion(minimum));
        shouldEqual(first.hashCode(), new PolicyVersion(minimum).hashCode());
        shouldEqual(first.equals(new PolicyVersion(2L)), false);

        assertInvalidNumericVersion(0L);
        assertInvalidNumericVersion(-1L);
        assertInvalidNumericVersion(Long.MIN_VALUE);

        String[] invalidWireTokens = {
                null,
                "",
                "0",
                "00",
                "01",
                "+1",
                "-1",
                " 1",
                "1 ",
                "1\n",
                "١",
                "１",
                "9223372036854775808",
                "9999999999999999999999999999999999999999"
        };
        for (String invalidWireToken : invalidWireTokens) {
            assertInvalidWireToken(invalidWireToken);
        }
    }

    private void assertInvalidNumericVersion(long invalidValue) {
        assertInvalid(() -> new PolicyVersion(invalidValue));
    }

    private void assertInvalidWireToken(String invalidWireToken) {
        assertInvalid(() -> PolicyVersion.fromWireToken(invalidWireToken));
    }

    private void assertInvalid(Runnable construction) {
        try {
            construction.run();
            throw new AssertionError("Expected an invalid policy version to be rejected");
        } catch (IllegalArgumentException invalidVersion) {
            shouldEqual(
                    invalidVersion.getClass().getName(),
                    "com.magrathea.trustengine.kms.policy.InvalidPolicyVersionException");
            shouldEqual(readCode(invalidVersion), "INVALID_POLICY_VERSION");
            shouldEqual(
                    invalidVersion.getMessage(),
                    "PolicyVersion must be in the range 1 through 9223372036854775807 with a canonical unsigned decimal wire token");
        }
    }

    private String readCode(IllegalArgumentException invalidVersion) {
        try {
            return (String) invalidVersion.getClass().getMethod("code").invoke(invalidVersion);
        } catch (NoSuchMethodException | IllegalAccessException | InvocationTargetException reflectionFailure) {
            throw new AssertionError("Expected a stable typed policy version failure", reflectionFailure);
        }
    }
}
