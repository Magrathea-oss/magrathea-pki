package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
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
}
