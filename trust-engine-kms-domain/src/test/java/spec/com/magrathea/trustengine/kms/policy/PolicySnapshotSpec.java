package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.policy.InvalidPolicySnapshotException;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;

import java.lang.reflect.RecordComponent;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

public class PolicySnapshotSpec extends PolicySnapshotSpecSupport {
    /**
     * ADR 0012; REQ-KMS-KEY-POLICY-001/002 — features/kms/key-policy.feature
     */
    public void it_preserves_one_bounded_immutable_policy_snapshot_in_canonical_rule_order() {
        PolicyId policyId = new PolicyId("cG9saWN5LTAwMDAwMDAwMQ");
        PolicyVersion version = new PolicyVersion(7L);
        PolicyRule allow = rule("cnVsZS1hbGxvdy0wMDAwMQ", PolicyEffect.ALLOW);
        PolicyRule denyOne = rule("cnVsZS1kZW55LS0wMDAwMQ", PolicyEffect.DENY);
        PolicyRule denyTwo = rule("cnVsZS1kZW55LS0wMDAwMg", PolicyEffect.DENY);
        ArrayList<PolicyRule> suppliedRules = new ArrayList<>(List.of(denyTwo, allow, denyOne));

        PolicySnapshot snapshot = new PolicySnapshot(policyId, version, suppliedRules);

        shouldEqual(snapshot.policyId(), policyId);
        shouldEqual(snapshot.version(), version);
        shouldEqual(snapshot.rules(), List.of(allow, denyOne, denyTwo));
        suppliedRules.clear();
        shouldEqual(snapshot.rules(), List.of(allow, denyOne, denyTwo));
        try {
            snapshot.rules().add(allow);
            throw new AssertionError("Expected exposed snapshot rules to be unmodifiable");
        } catch (UnsupportedOperationException expected) {
            shouldEqual(snapshot.rules(), List.of(allow, denyOne, denyTwo));
        }

        shouldBeARecord();
        RecordComponent[] components = PolicySnapshot.class.getRecordComponents();
        shouldEqual(components.length, 3);
        shouldEqual(components[0].getName(), "policyId");
        shouldEqual(components[0].getType(), PolicyId.class);
        shouldEqual(components[1].getName(), "version");
        shouldEqual(components[1].getType(), PolicyVersion.class);
        shouldEqual(components[2].getName(), "rules");
        shouldEqual(components[2].getGenericType().getTypeName(), "java.util.List<com.magrathea.trustengine.kms.policy.PolicyRule>");

        List<PolicyRule> maximumRules = new ArrayList<>();
        for (int index = 0; index < 64; index++) {
            maximumRules.add(ruleIdFor(index));
        }
        shouldEqual(new PolicySnapshot(policyId, version, maximumRules).rules().size(), 64);

        List<List<PolicyRule>> invalidRuleLists = new ArrayList<>();
        invalidRuleLists.add(List.of());
        invalidRuleLists.add(List.of(allow, allow));
        ArrayList<PolicyRule> withNullElement = new ArrayList<>();
        withNullElement.add(null);
        invalidRuleLists.add(withNullElement);
        ArrayList<PolicyRule> tooManyRules = new ArrayList<>(maximumRules);
        tooManyRules.add(ruleIdFor(64));
        invalidRuleLists.add(tooManyRules);

        assertInvalidSnapshot(null, version, List.of(allow));
        assertInvalidSnapshot(policyId, null, List.of(allow));
        assertInvalidSnapshot(policyId, version, null);
        for (List<PolicyRule> invalidRules : invalidRuleLists) {
            assertInvalidSnapshot(policyId, version, invalidRules);
        }
    }

    private PolicyRule rule(String token, PolicyEffect effect) {
        return new PolicyRule(new PolicyRuleId(token), effect, PolicyOperation.SIGN_CONTENT);
    }

    private PolicyRule ruleIdFor(int suffix) {
        byte[] identifier = ByteBuffer.allocate(16).putLong(0L).putLong(suffix).array();
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(identifier);
        return rule(token, PolicyEffect.ALLOW);
    }

    private void assertInvalidSnapshot(
            PolicyId policyId,
            PolicyVersion version,
            List<PolicyRule> rules) {
        try {
            new PolicySnapshot(policyId, version, rules);
            throw new AssertionError("Expected an invalid policy snapshot to be rejected");
        } catch (InvalidPolicySnapshotException invalidSnapshot) {
            shouldEqual(invalidSnapshot.code(), "KEY_POLICY_SNAPSHOT_INVALID");
            shouldEqual(
                    invalidSnapshot.getMessage(),
                    "PolicySnapshot requires a policyId, version, and 1 through 64 unique non-null rules");
        }
    }
}
