package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicyEvaluationException;
import com.magrathea.trustengine.kms.policy.PolicyDecision;
import com.magrathea.trustengine.kms.policy.PolicyDecisionEffect;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluator;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;

import java.util.ArrayList;
import java.util.List;

public class PolicyEvaluatorSpec extends PolicyEvaluatorSpecSupport {
    /**
     * Accepted ADR 0012; REQ-KMS-KEY-POLICY-001/002 — features/kms/key-policy.feature
     */
    public void it_deterministically_composes_exact_operation_rules_with_a_fail_closed_default() {
        PolicyRuleId allowContentId = id("cnVsZS1hbGxvdy0wMDAwMQ");
        PolicyRuleId allowPrehashedId = id("cnVsZS1hbGxvdy0wMDAwMg");
        PolicyRuleId firstDenyId = id("cnVsZS1kZW55LS0wMDAwMQ");
        PolicyRuleId secondDenyId = id("cnVsZS1kZW55LS0wMDAwMg");

        PolicySnapshot denyPrecedenceSnapshot = snapshot(List.of(
                rule(secondDenyId, PolicyEffect.DENY, PolicyOperation.SIGN_CONTENT),
                rule(allowPrehashedId, PolicyEffect.ALLOW, PolicyOperation.SIGN_PREHASHED),
                rule(allowContentId, PolicyEffect.ALLOW, PolicyOperation.SIGN_CONTENT),
                rule(firstDenyId, PolicyEffect.DENY, PolicyOperation.SIGN_CONTENT)));
        List<PolicyRule> canonicalRulesBeforeEvaluation =
                new ArrayList<>(denyPrecedenceSnapshot.rules());

        PolicyEvaluator evaluator = new PolicyEvaluator();

        shouldEqual(
                evaluator.evaluate(denyPrecedenceSnapshot, PolicyOperation.SIGN_CONTENT),
                new PolicyDecision(
                        PolicyDecisionEffect.DENY,
                        List.of(firstDenyId, secondDenyId)));
        shouldEqual(
                evaluator.evaluate(denyPrecedenceSnapshot, PolicyOperation.SIGN_PREHASHED),
                new PolicyDecision(PolicyDecisionEffect.ALLOW, List.of()));
        shouldEqual(denyPrecedenceSnapshot.rules(), canonicalRulesBeforeEvaluation);

        PolicySnapshot oppositeDenySnapshot = snapshot(List.of(
                rule(firstDenyId, PolicyEffect.DENY, PolicyOperation.SIGN_PREHASHED),
                rule(allowContentId, PolicyEffect.ALLOW, PolicyOperation.SIGN_CONTENT)));
        shouldEqual(
                evaluator.evaluate(oppositeDenySnapshot, PolicyOperation.SIGN_CONTENT),
                new PolicyDecision(PolicyDecisionEffect.ALLOW, List.of()));

        PolicySnapshot noMatchingRuleSnapshot = snapshot(List.of(
                rule(allowPrehashedId, PolicyEffect.ALLOW, PolicyOperation.SIGN_PREHASHED)));
        shouldEqual(
                evaluator.evaluate(noMatchingRuleSnapshot, PolicyOperation.SIGN_CONTENT),
                new PolicyDecision(PolicyDecisionEffect.DENY, List.of()));

        assertInvalidEvaluation(evaluator, null, PolicyOperation.SIGN_CONTENT);
        assertInvalidEvaluation(evaluator, noMatchingRuleSnapshot, null);
    }

    private PolicySnapshot snapshot(List<PolicyRule> rules) {
        return new PolicySnapshot(
                new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"),
                new PolicyVersion(1L),
                rules);
    }

    private PolicyRule rule(
            PolicyRuleId id,
            PolicyEffect effect,
            PolicyOperation operation) {
        return new PolicyRule(id, effect, operation);
    }

    private PolicyRuleId id(String token) {
        return new PolicyRuleId(token);
    }

    private void assertInvalidEvaluation(
            PolicyEvaluator evaluator,
            PolicySnapshot snapshot,
            PolicyOperation operation) {
        try {
            evaluator.evaluate(snapshot, operation);
            throw new AssertionError("Expected null policy evaluation input to be rejected");
        } catch (InvalidPolicyEvaluationException invalidEvaluation) {
            shouldEqual(
                    invalidEvaluation.getMessage(),
                    "Policy evaluation requires a non-null snapshot and operation");
        }
    }
}
