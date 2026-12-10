package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyEvaluationIdException;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;

public class PolicyEvaluationIdSpec extends PolicyEvaluationIdSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002/005 — features/kms/key-policy.feature
     */
    public void it_preserves_only_a_caller_supplied_canonical_16_byte_base64url_policy_evaluation_identity() {
        String canonicalToken = "ZXZhbHVhdGlvbi0wMDAwMQ";

        shouldBeARecord();
        beConstructedWith(canonicalToken);
        token().shouldReturn(canonicalToken);
        for (char canonicalTail : new char[]{'A', 'Q', 'g', 'w'}) {
            String canonicalTailToken = canonicalToken.substring(0, 21) + canonicalTail;
            shouldEqual(new PolicyEvaluationId(canonicalTailToken).token(), canonicalTailToken);
        }

        PolicyEvaluationId identity = new PolicyEvaluationId(canonicalToken);
        shouldEqual(identity, new PolicyEvaluationId(canonicalToken));
        shouldEqual(identity.hashCode(), new PolicyEvaluationId(canonicalToken).hashCode());
        shouldEqual(identity.equals(new PolicyEvaluationId("zXZhbHVhdGlvbi0wMDAwMQ")), false);
        shouldEqual(identity.equals(new PolicyId(canonicalToken)), false);

        String[] invalidTokens = {
                null,
                "",
                "ZXZhbHVhdGlvbi0wMDAwM",
                "ZXZhbHVhdGlvbi0wMDAwMQQ",
                "ZXZhbHVhdGlvbi0wMDAwMQ==",
                "+XZhbHVhdGlvbi0wMDAwMQ",
                "/XZhbHVhdGlvbi0wMDAwMQ",
                "éXZhbHVhdGlvbi0wMDAwMQ",
                "ZXZhbHVhdGlvbi0wMDAwMR"
        };

        for (String invalidToken : invalidTokens) {
            try {
                new PolicyEvaluationId(invalidToken);
                throw new AssertionError("Expected an invalid policy evaluation identity to be rejected");
            } catch (InvalidPolicyEvaluationIdException invalidIdentity) {
                shouldEqual(invalidIdentity.code(), "INVALID_POLICY_EVALUATION_ID");
                shouldEqual(
                        invalidIdentity.getMessage(),
                        "PolicyEvaluationId must be a canonical 16-byte unpadded base64url token");
                if (invalidToken != null && !invalidToken.isEmpty()) {
                    shouldEqual(invalidIdentity.getMessage().contains(invalidToken), false);
                }
            }
        }
    }
}
