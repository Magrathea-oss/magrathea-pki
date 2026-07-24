package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DiffResult;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import java.util.List;
import java.util.Set;

public class DiffResultSpec extends DiffResultSpecSupport {

    public void it_accepts_full_diff_result() {
        Set<ValidatorId> validatorsAdded = Set.of(new ValidatorId("validator-aa"));
        Set<ValidatorId> validatorsRemoved = Set.of(new ValidatorId("validator-bb"));
        List<PolicyRule> rulesAdded = List.of(new PolicyRule("admit", new ValidatorId("validator-aa")));
        List<PolicyRule> rulesRemoved = List.of(new PolicyRule("deny", new ValidatorId("validator-bb")));

        shouldBeARecord();
        beConstructedWith(
            true, true, false,
            validatorsAdded, validatorsRemoved,
            rulesAdded, rulesRemoved,
            "schema version and policy ID changed");

        // zero-argument accessor expectations for each component
        schemaVersionChanged().shouldReturn(true);
        policyIdChanged().shouldReturn(true);
        catalogVersionChanged().shouldReturn(false);
        validatorsAdded().shouldReturn(validatorsAdded);
        validatorsRemoved().shouldReturn(validatorsRemoved);
        rulesAdded().shouldReturn(rulesAdded);
        rulesRemoved().shouldReturn(rulesRemoved);
        summary().shouldReturn("schema version and policy ID changed");
    }

    public void it_rejects_null_summary() {
        Set<ValidatorId> emptySet = Set.of();
        List<PolicyRule> emptyList = List.of();

        rejects(() -> new DiffResult(
            false, false, false,
            emptySet, emptySet,
            emptyList, emptyList,
            null));
    }

    public void it_preserves_all_accessors() {
        Set<ValidatorId> validatorsAdded = Set.of(new ValidatorId("validator-cc"));
        Set<ValidatorId> validatorsRemoved = Set.of();
        List<PolicyRule> rulesAdded = List.of(
            new PolicyRule("admit", new ValidatorId("validator-cc")));
        List<PolicyRule> rulesRemoved = List.of(
            new PolicyRule("deny", new ValidatorId("validator-aa")));

        // zero-argument accessor expectations for each component
        beConstructedWith(
            false, true, true,
            validatorsAdded, validatorsRemoved,
            rulesAdded, rulesRemoved,
            "policy ID and catalog version changed");
        schemaVersionChanged().shouldReturn(false);
        policyIdChanged().shouldReturn(true);
        catalogVersionChanged().shouldReturn(true);
        validatorsAdded().shouldReturn(validatorsAdded);
        validatorsRemoved().shouldReturn(validatorsRemoved);
        rulesAdded().shouldReturn(rulesAdded);
        rulesRemoved().shouldReturn(rulesRemoved);
        summary().shouldReturn("policy ID and catalog version changed");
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
