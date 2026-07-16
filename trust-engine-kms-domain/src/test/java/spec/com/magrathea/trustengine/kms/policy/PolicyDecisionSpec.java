package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyDecisionException;
import com.magrathea.trustengine.kms.policy.PolicyDecision;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;

import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;

public class PolicyDecisionSpec extends PolicyDecisionSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002 — features/kms/key-policy.feature
     */
    public void it_preserves_one_canonical_immutable_allow_or_deny_decision() {
        PolicyRuleId firstId = new PolicyRuleId("cnVsZS1kZW55LS0wMDAwMQ");
        PolicyRuleId secondId = new PolicyRuleId("cnVsZS1kZW55LS0wMDAwMg");
        ArrayList<PolicyRuleId> suppliedIds = new ArrayList<>(List.of(secondId, firstId));

        shouldBeARecord();
        beConstructedWith(PolicyDecisionEffect.DENY, suppliedIds);
        effect().shouldReturn(PolicyDecisionEffect.DENY);
        denyingRuleIds().shouldReturn(List.of(firstId, secondId));

        PolicyDecision denied = new PolicyDecision(PolicyDecisionEffect.DENY, suppliedIds);
        suppliedIds.clear();
        shouldEqual(denied.denyingRuleIds(), List.of(firstId, secondId));
        try {
            denied.denyingRuleIds().add(firstId);
            throw new AssertionError("Expected denying rule IDs to be unmodifiable");
        } catch (UnsupportedOperationException expected) {
            shouldEqual(denied.denyingRuleIds(), List.of(firstId, secondId));
        }

        shouldEqual(
                denied,
                new PolicyDecision(PolicyDecisionEffect.DENY, List.of(secondId, firstId)));
        shouldEqual(
                denied.hashCode(),
                new PolicyDecision(PolicyDecisionEffect.DENY, List.of(secondId, firstId)).hashCode());
        shouldEqual(
                denied.equals(new PolicyDecision(PolicyDecisionEffect.DENY, List.of(firstId))),
                false);

        shouldEqual(
                Set.of(PolicyDecisionEffect.values()),
                Set.of(PolicyDecisionEffect.ALLOW, PolicyDecisionEffect.DENY));
        shouldEqual(
                new PolicyDecision(PolicyDecisionEffect.ALLOW, List.of()).denyingRuleIds(),
                List.of());
        shouldEqual(
                new PolicyDecision(PolicyDecisionEffect.DENY, List.of()).denyingRuleIds(),
                List.of());

        RecordComponent[] components = PolicyDecision.class.getRecordComponents();
        shouldEqual(components.length, 2);
        shouldEqual(components[0].getName(), "effect");
        shouldEqual(components[0].getType(), PolicyDecisionEffect.class);
        shouldEqual(components[1].getName(), "denyingRuleIds");
        shouldEqual(
                components[1].getGenericType().getTypeName(),
                "java.util.List<com.magrathea.trustengine.kms.policy.PolicyRuleId>");

        List<PolicyRuleId> maximumIds = ruleIds(64);
        shouldEqual(
                new PolicyDecision(PolicyDecisionEffect.DENY, maximumIds).denyingRuleIds().size(),
                64);

        assertInvalidDecision(null, List.of());
        assertInvalidDecision(PolicyDecisionEffect.DENY, null);
        ArrayList<PolicyRuleId> withNullElement = new ArrayList<>();
        withNullElement.add(null);
        assertInvalidDecision(PolicyDecisionEffect.DENY, withNullElement);
        assertInvalidDecision(PolicyDecisionEffect.DENY, List.of(firstId, firstId));
        assertInvalidDecision(PolicyDecisionEffect.DENY, ruleIds(65));
        assertInvalidDecision(PolicyDecisionEffect.ALLOW, List.of(firstId));
    }

    private List<PolicyRuleId> ruleIds(int count) {
        List<PolicyRuleId> ids = new ArrayList<>();
        for (int index = 0; index < count; index++) {
            byte[] identifier = ByteBuffer.allocate(16).putLong(0L).putLong(index).array();
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(identifier);
            ids.add(new PolicyRuleId(token));
        }
        return ids;
    }

    private void assertInvalidDecision(
            PolicyDecisionEffect effect,
            List<PolicyRuleId> denyingRuleIds) {
        try {
            new PolicyDecision(effect, denyingRuleIds);
            throw new AssertionError("Expected an invalid policy decision to be rejected");
        } catch (InvalidPolicyDecisionException invalidDecision) {
            shouldEqual(invalidDecision.code(), "INVALID_POLICY_DECISION");
            shouldEqual(
                    invalidDecision.getMessage(),
                    "PolicyDecision requires a non-null effect and 0 through 64 unique non-null "
                            + "denying rule IDs; ALLOW requires no denying rule IDs");
        }
    }
}
