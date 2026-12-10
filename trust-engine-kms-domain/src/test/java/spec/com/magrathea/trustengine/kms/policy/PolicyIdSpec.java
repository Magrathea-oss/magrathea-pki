package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyIdException;
import com.magrathea.trustengine.kms.policy.PolicyId;

public class PolicyIdSpec extends PolicyIdSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002/005 — features/kms/key-policy.feature
     */
    public void it_accepts_only_a_canonical_16_byte_base64url_policy_identity_without_normalization() {
        String canonicalToken = "cG9saWN5LTAwMDAwMDAwMQ";

        shouldBeARecord();
        beConstructedWith(canonicalToken);
        token().shouldReturn(canonicalToken);
        for (char canonicalTail : new char[]{'A', 'Q', 'g', 'w'}) {
            String canonicalTailToken = canonicalToken.substring(0, 21) + canonicalTail;
            shouldEqual(new PolicyId(canonicalTailToken).token(), canonicalTailToken);
        }

        PolicyId identity = new PolicyId(canonicalToken);
        shouldEqual(identity, new PolicyId(canonicalToken));
        shouldEqual(identity.hashCode(), new PolicyId(canonicalToken).hashCode());
        shouldEqual(identity.equals(new PolicyId("CG9saWN5LTAwMDAwMDAwMQ")), false);

        String[] invalidTokens = {
                null,
                "",
                "cG9saWN5LTAwMDAwMDAwM",
                "cG9saWN5LTAwMDAwMDAwMQQ",
                "cG9saWN5LTAwMDAwMDAwMQ==",
                "+G9saWN5LTAwMDAwMDAwMQ",
                "/G9saWN5LTAwMDAwMDAwMQ",
                "éG9saWN5LTAwMDAwMDAwMQ",
                "cG9saWN5LTAwMDAwMDAwMR"
        };

        for (String invalidToken : invalidTokens) {
            try {
                new PolicyId(invalidToken);
                throw new AssertionError("Expected an invalid policy identity to be rejected");
            } catch (InvalidPolicyIdException invalidIdentity) {
                shouldEqual(invalidIdentity.code(), "INVALID_POLICY_ID");
                shouldEqual(
                        invalidIdentity.getMessage(),
                        "PolicyId must be a canonical 16-byte unpadded base64url token");
                if (invalidToken != null && !invalidToken.isEmpty()) {
                    shouldEqual(invalidIdentity.getMessage().contains(invalidToken), false);
                }
            }
        }
    }
}
