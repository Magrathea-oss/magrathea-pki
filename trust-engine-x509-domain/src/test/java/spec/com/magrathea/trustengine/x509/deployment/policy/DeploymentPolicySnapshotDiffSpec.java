package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshotDiff;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DiffResult;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import java.util.List;
import java.util.Set;

public class DeploymentPolicySnapshotDiffSpec extends DeploymentPolicySnapshotDiffSpecSupport {

    private static final ValidatorCatalogVersion CATALOG_VERSION = new ValidatorCatalogVersion("validator-catalog-v1");
    private static final ValidatorId VALIDATOR_AA = new ValidatorId("validator-aa");
    private static final DeploymentPolicySchemaVersion SCHEMA_VERSION = new DeploymentPolicySchemaVersion("deployment-policy-v1");
    private static final DeploymentPolicyId POLICY_ID = new DeploymentPolicyId(
            "deployment-policy-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");

    public void it_computes_diff_for_identical_snapshots() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        DeploymentPolicySnapshot before = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));
        DeploymentPolicySnapshot after = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));

        shouldBeARecord();
        beConstructedWith(before, after);

        DiffResult result = subject().diff();
        shouldEqual(result.schemaVersionChanged(), false);
        shouldEqual(result.policyIdChanged(), false);
        shouldEqual(result.catalogVersionChanged(), false);
        shouldEqual(result.validatorsAdded(), Set.of());
        shouldEqual(result.validatorsRemoved(), Set.of());
        shouldEqual(result.rulesAdded(), List.of());
        shouldEqual(result.rulesRemoved(), List.of());
        shouldEqual(result.summary(), "no changes");
    }

    public void it_rejects_null_before_snapshot() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        DeploymentPolicySnapshot after = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));

        rejects(() -> new DeploymentPolicySnapshotDiff(null, after));
    }

    public void it_rejects_null_after_snapshot() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        DeploymentPolicySnapshot before = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));

        rejects(() -> new DeploymentPolicySnapshotDiff(before, null));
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
