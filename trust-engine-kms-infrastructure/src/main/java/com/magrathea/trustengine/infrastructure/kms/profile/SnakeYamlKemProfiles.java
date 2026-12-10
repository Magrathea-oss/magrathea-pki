package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.kem.KemProfile;
import com.magrathea.trustengine.application.kms.kem.KemProfiles;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/** Strict YAML admission binding selected ML-KEM profiles to opaque handles. */
public final class SnakeYamlKemProfiles implements KemProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "keyAlgorithm", "operations");
    private final Map<KeyHandle, KemProfile> selected;

    public SnakeYamlKemProfiles(Map<KeyHandle, byte[]> yaml) {
        selected = yaml.entrySet().stream().collect(Collectors.toUnmodifiableMap(Map.Entry::getKey, entry -> {
            byte[] document = entry.getValue().clone();
            var fields = KmsProfileYaml.read(document);
            if (!fields.keySet().equals(FIELDS) || !"kms-key-encapsulation-v1".equals(fields.get("schemaVersion"))
                    || !(fields.get("keyAlgorithm") instanceof String token)
                    || !(fields.get("operations") instanceof List<?> values)) throw invalid();
            var algorithm = KmsKeyAlgorithm.findByWireToken(token).orElseThrow(SnakeYamlKemProfiles::invalid);
            var operations = EnumSet.noneOf(KemProfile.Operation.class);
            for (var value : values) {
                if (!(value instanceof String operation) || !operations.add(KemProfile.Operation.valueOf(operation))) {
                    throw invalid();
                }
            }
            return new KemProfile(KmsProfileYaml.revision(document), algorithm, operations);
        }));
    }

    @Override public Optional<KemProfile> selectedFor(KeyHandle key) {
        return Optional.ofNullable(selected.get(key));
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid KEM profile YAML document");
    }
}
