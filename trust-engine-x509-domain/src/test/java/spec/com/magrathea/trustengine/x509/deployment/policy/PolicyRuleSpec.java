package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;

public class PolicyRuleSpec extends PolicyRuleSpecSupport {

    public void it_accepts_valid_rule() {
        PolicyRule rule = new PolicyRule("admit", new ValidatorId("validator-aa"));
        shouldBeARecord();
        beConstructedWith("admit", new ValidatorId("validator-aa"));
        action().shouldReturn("admit");
        validatorId().shouldReturn(new ValidatorId("validator-aa"));
    }

    public void it_rejects_null_action() {
        rejects(() -> new PolicyRule(null, new ValidatorId("validator-aa")));
    }

    public void it_rejects_null_validator_id() {
        rejects(() -> new PolicyRule("admit", null));
    }

    public void it_preserves_action_accessor() {
        PolicyRule rule = new PolicyRule("deny", new ValidatorId("validator-bb"));
        beConstructedWith("deny", new ValidatorId("validator-bb"));
        action().shouldReturn("deny");
    }

    public void it_preserves_validator_id_accessor() {
        PolicyRule rule = new PolicyRule("admit", new ValidatorId("validator-cc"));
        beConstructedWith("admit", new ValidatorId("validator-cc"));
        validatorId().shouldReturn(new ValidatorId("validator-cc"));
    }

    private static void rejects(Runnable construction) {
        try {
            construction.run();
            throw new AssertionError("Expected IllegalArgumentException but construction succeeded");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }
}
