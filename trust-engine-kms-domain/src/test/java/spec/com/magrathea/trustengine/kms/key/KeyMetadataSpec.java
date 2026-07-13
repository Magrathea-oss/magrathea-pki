package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyLifecycleTransitionRejectedException;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

public class KeyMetadataSpec extends KeyMetadataSpecSupport {
    public void it_preserves_generated_key_metadata_as_an_immutable_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> suppliedUsages = new HashSet<>(Set.of(KmsKeyUsage.SIGN));
        String label = "code-signing-key";
        KeyLifecycleState state = KeyLifecycleState.ENABLED;
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-12T12:00:00Z");

        shouldBeARecord();
        beConstructedWith(algorithm, suppliedUsages, label, state, origin, createdAt);
        algorithm().shouldReturn(algorithm);

        suppliedUsages.clear();

        usages().shouldReturn(Set.of(KmsKeyUsage.SIGN));
        label().shouldReturn(label);
        state().shouldReturn(state);
        origin().shouldReturn(origin);
        createdAt().shouldReturn(createdAt);
    }

    public void it_completes_audit_backed_activation_as_a_new_preserved_metadata_snapshot() {
        KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.EC_P256;
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN);
        String label = "audit-backed-signing-key";
        KeyOrigin origin = KeyOrigin.GENERATED;
        Instant createdAt = Instant.parse("2026-07-13T08:30:00.123456789Z");
        KeyMetadata pendingAudit = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.PENDING_AUDIT, origin, createdAt);

        KeyMetadata enabled = pendingAudit.completeAuditBackedActivation();

        shouldEqual(enabled == pendingAudit, false);
        shouldEqual(enabled.algorithm(), algorithm);
        shouldEqual(enabled.usages(), usages);
        shouldEqual(enabled.label(), label);
        shouldEqual(enabled.state(), KeyLifecycleState.ENABLED);
        shouldEqual(enabled.origin(), origin);
        shouldEqual(enabled.createdAt(), createdAt);
        shouldEqual(pendingAudit.state(), KeyLifecycleState.PENDING_AUDIT);

        KeyMetadata invalidSource = new KeyMetadata(
                algorithm, usages, label, KeyLifecycleState.ENABLED, origin, createdAt);
        try {
            invalidSource.completeAuditBackedActivation();
            throw new AssertionError("Expected metadata outside PENDING_AUDIT to reject audit-backed activation");
        } catch (KeyLifecycleTransitionRejectedException rejection) {
            shouldEqual(rejection.getMessage(),
                    "Key lifecycle transition from ENABLED to ENABLED is not permitted");
        }
    }
}
