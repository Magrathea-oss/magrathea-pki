package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;

import java.util.ArrayList;
import java.util.List;

public class DeploymentPolicySnapshotSpec extends DeploymentPolicySnapshotSpecSupport {

    private DeploymentPolicySchemaVersion schemaVersion = new DeploymentPolicySchemaVersion("deployment-policy-v1");
    private DeploymentPolicyId policyId = new DeploymentPolicyId(
            "deployment-policy-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    private ValidatorCatalogVersion catalogVersion = new ValidatorCatalogVersion("validator-catalog-v1");
    private ValidatorCatalog validatorCatalog = new ValidatorCatalog(catalogVersion, 
            java.util.Set.of(new ValidatorId("validator-aa")));
    private List<PolicyRule> rules = List.of(
            new PolicyRule("admit", new ValidatorId("validator-aa")));

    public void it_accepts_valid_snapshot() {
        shouldBeARecord();
        beConstructedWith(schemaVersion, policyId, catalogVersion, validatorCatalog, rules);

        schemaVersion().shouldReturn(schemaVersion);
        policyId().shouldReturn(policyId);
        catalogVersion().shouldReturn(catalogVersion);
        validatorCatalog().shouldReturn(validatorCatalog);
        rules().shouldReturn(rules);
    }

    public void it_rejects_null_schema_version() {
        rejects(() -> new DeploymentPolicySnapshot(
                null, policyId, catalogVersion, validatorCatalog, rules));
    }

    public void it_rejects_null_policy_id() {
        rejects(() -> new DeploymentPolicySnapshot(
                schemaVersion, null, catalogVersion, validatorCatalog, rules));
    }

    public void it_rejects_null_catalog_version() {
        rejects(() -> new DeploymentPolicySnapshot(
                schemaVersion, policyId, null, validatorCatalog, rules));
    }

    public void it_rejects_null_validator_catalog() {
        rejects(() -> new DeploymentPolicySnapshot(
                schemaVersion, policyId, catalogVersion, null, rules));
    }

    public void it_snapshots_rules_at_construction() {
        List<PolicyRule> sourceRules = new ArrayList<>(rules);
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                schemaVersion, policyId, catalogVersion, validatorCatalog, sourceRules);

        sourceRules.add(new PolicyRule("deny", new ValidatorId("validator-aa")));

        shouldEqual(snapshot.rules().size(), 1);
    }

    public void it_exposes_rules_as_an_immutable_list() {
        List<PolicyRule> sourceRules = new ArrayList<>(rules);
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                schemaVersion, policyId, catalogVersion, validatorCatalog, sourceRules);

        shouldThrow(UnsupportedOperationException.class)
                .during(() -> snapshot.rules().add(new PolicyRule("deny", new ValidatorId("validator-aa"))));
    }

    public void it_rejects_null_rules_list() {
        rejects(() -> new DeploymentPolicySnapshot(
                schemaVersion, policyId, catalogVersion, validatorCatalog, null));
    }

    public void it_rejects_empty_rules_list() {
        rejects(() -> new DeploymentPolicySnapshot(
                schemaVersion, policyId, catalogVersion, validatorCatalog, List.of()));
    }

    public void it_preserves_all_accessors() {
        beConstructedWith(schemaVersion, policyId, catalogVersion, validatorCatalog, rules);

        schemaVersion().shouldReturn(schemaVersion);
        policyId().shouldReturn(policyId);
        catalogVersion().shouldReturn(catalogVersion);
        validatorCatalog().shouldReturn(validatorCatalog);
        rules().shouldReturn(rules);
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
