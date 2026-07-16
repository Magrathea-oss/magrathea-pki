package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyRuleException;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;

import java.lang.reflect.RecordComponent;

public class PolicyRuleSpec extends PolicyRuleSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002 — features/kms/key-policy.feature
     */
    public void it_preserves_one_typed_immutable_policy_rule_and_rejects_incomplete_rules() {
        PolicyRuleId id = new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMQ");
        PolicyEffect effect = PolicyEffect.ALLOW;
        PolicyOperation operation = PolicyOperation.SIGN_CONTENT;

        shouldBeARecord();
        beConstructedWith(id, effect, operation);
        id().shouldReturn(id);
        effect().shouldReturn(effect);
        operation().shouldReturn(operation);

        PolicyRule rule = new PolicyRule(id, effect, operation);
        shouldEqual(rule, new PolicyRule(id, effect, operation));
        shouldEqual(rule.hashCode(), new PolicyRule(id, effect, operation).hashCode());

        RecordComponent[] components = PolicyRule.class.getRecordComponents();
        shouldEqual(components.length, 3);
        shouldEqual(components[0].getName(), "id");
        shouldEqual(components[0].getType(), PolicyRuleId.class);
        shouldEqual(components[1].getName(), "effect");
        shouldEqual(components[1].getType(), PolicyEffect.class);
        shouldEqual(components[2].getName(), "operation");
        shouldEqual(components[2].getType(), PolicyOperation.class);

        Object[][] incompleteRules = {
                {null, effect, operation},
                {id, null, operation},
                {id, effect, null}
        };
        for (Object[] incompleteRule : incompleteRules) {
            try {
                new PolicyRule(
                        (PolicyRuleId) incompleteRule[0],
                        (PolicyEffect) incompleteRule[1],
                        (PolicyOperation) incompleteRule[2]);
                throw new AssertionError("Expected an incomplete policy rule to be rejected");
            } catch (InvalidPolicyRuleException invalidRule) {
                shouldEqual(invalidRule.code(), "INVALID_POLICY_RULE");
                shouldEqual(invalidRule.getMessage(), "PolicyRule components must not be null");
            }
        }
    }
}
