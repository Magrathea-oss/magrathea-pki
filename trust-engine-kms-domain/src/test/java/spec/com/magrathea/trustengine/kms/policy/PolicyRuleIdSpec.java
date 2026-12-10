package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyRuleIdException;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;

public class PolicyRuleIdSpec extends PolicyRuleIdSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002/005 — features/kms/key-policy.feature
     */
    public void it_accepts_only_a_canonical_16_byte_base64url_policy_rule_identity_without_normalization() {
        String canonicalToken = "cnVsZS1hbGxvdy0wMDAwMQ";

        shouldBeARecord();
        beConstructedWith(canonicalToken);
        token().shouldReturn(canonicalToken);
        for (char canonicalTail : new char[]{'A', 'Q', 'g', 'w'}) {
            String canonicalTailToken = canonicalToken.substring(0, 21) + canonicalTail;
            shouldEqual(new PolicyRuleId(canonicalTailToken).token(), canonicalTailToken);
        }

        PolicyRuleId identity = new PolicyRuleId(canonicalToken);
        shouldEqual(identity, new PolicyRuleId(canonicalToken));
        shouldEqual(identity.hashCode(), new PolicyRuleId(canonicalToken).hashCode());
        shouldEqual(identity.equals(new PolicyRuleId("CnVsZS1hbGxvdy0wMDAwMQ")), false);

        String[] invalidTokens = {
                null,
                "",
                "cnVsZS1hbGxvdy0wMDAwM",
                "cnVsZS1hbGxvdy0wMDAwMQQ",
                "cnVsZS1hbGxvdy0wMDAwMQ==",
                "+nVsZS1hbGxvdy0wMDAwMQ",
                "/nVsZS1hbGxvdy0wMDAwMQ",
                "énVsZS1hbGxvdy0wMDAwMQ",
                "cnVsZS1hbGxvdy0wMDAwMR"
        };

        for (String invalidToken : invalidTokens) {
            try {
                new PolicyRuleId(invalidToken);
                throw new AssertionError("Expected an invalid policy rule identity to be rejected");
            } catch (InvalidPolicyRuleIdException invalidIdentity) {
                shouldEqual(invalidIdentity.code(), "INVALID_POLICY_RULE_ID");
                shouldEqual(
                        invalidIdentity.getMessage(),
                        "PolicyRuleId must be a canonical 16-byte unpadded base64url token");
                if (invalidToken != null && !invalidToken.isEmpty()) {
                    shouldEqual(invalidIdentity.getMessage().contains(invalidToken), false);
                }
            }
        }
    }
}
