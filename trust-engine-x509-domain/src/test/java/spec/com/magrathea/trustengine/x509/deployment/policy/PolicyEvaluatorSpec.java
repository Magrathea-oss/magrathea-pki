package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import com.magrathea.trustengine.x509.deployment.policy.PolicyEvaluator;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;

import java.util.List;
import java.util.Set;

public class PolicyEvaluatorSpec extends PolicyEvaluatorSpecSupport {

    private static final ValidatorCatalogVersion CATALOG_VERSION = new ValidatorCatalogVersion("validator-catalog-v1");
    private static final ValidatorId VALIDATOR_AA = new ValidatorId("validator-aa");
    private static final ValidatorId VALIDATOR_BB = new ValidatorId("validator-bb");
    private static final CertificateProfileId PROFILE_ID = new CertificateProfileId(
            "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
    private static final DeploymentPolicySchemaVersion SCHEMA_VERSION = new DeploymentPolicySchemaVersion("deployment-policy-v1");
    private static final DeploymentPolicyId POLICY_ID = new DeploymentPolicyId(
            "deployment-policy-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");

    public void it_accepts_valid_catalog() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));

        shouldBeARecord();
        beConstructedWith(catalog);
        catalog().shouldReturn(catalog);
    }

    public void it_rejects_null_catalog() {
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
        beConstructedWith((ValidatorCatalog) null);
    }

    public void it_evaluates_snapshot_with_valid_rules() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        PolicyEvaluator evaluator = new PolicyEvaluator(catalog);
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));

        EvaluationResult result = evaluator.evaluate(snapshot, PROFILE_ID);
        shouldEqual(result.admitted(), true);
        shouldEqual(result.reason(), "policy allows");
    }

    public void it_rejects_null_snapshot() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        PolicyEvaluator evaluator = new PolicyEvaluator(catalog);

        shouldThrow(IllegalArgumentException.class).during(() -> evaluator.evaluate(null, PROFILE_ID));
    }

    public void it_rejects_null_profile_id() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        PolicyEvaluator evaluator = new PolicyEvaluator(catalog);
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_AA)));

        shouldThrow(IllegalArgumentException.class).during(() -> evaluator.evaluate(snapshot, null));
    }

    public void it_rejects_snapshot_with_missing_validator() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        PolicyEvaluator evaluator = new PolicyEvaluator(catalog);
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("admit", VALIDATOR_BB)));

        EvaluationResult result = evaluator.evaluate(snapshot, PROFILE_ID);
        shouldEqual(result.admitted(), false);
        shouldEqual(result.reason(), "validator not found: validator-bb");
    }

    public void it_rejects_snapshot_with_no_rules() {
        ValidatorCatalog catalog = new ValidatorCatalog(CATALOG_VERSION, Set.of(VALIDATOR_AA));
        PolicyEvaluator evaluator = new PolicyEvaluator(catalog);
        // The snapshot enforces at least one rule in its constructor.
        // The evaluator defensively checks rules presence and returns fail-closed
        // if no applicable rule exists (all rules are deny rules with no admit).
        DeploymentPolicySnapshot snapshot = new DeploymentPolicySnapshot(
                SCHEMA_VERSION, POLICY_ID, CATALOG_VERSION, catalog,
                List.of(new PolicyRule("deny", VALIDATOR_AA)));

        EvaluationResult result = evaluator.evaluate(snapshot, PROFILE_ID);
        shouldEqual(result.admitted(), false);
        shouldEqual(result.reason(), "no applicable rule");
    }

    public void it_rejects_snapshot_with_null_catalog_in_evaluator() {
        shouldThrow(IllegalArgumentException.class).duringInstantiation();
        beConstructedWith((ValidatorCatalog) null);
    }
}
