package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.encryption.profile.AesContentProfile;
import com.magrathea.trustengine.application.kms.encryption.profile.AesContentProfile.Operation;
import com.magrathea.trustengine.application.kms.encryption.profile.AesContentProfiles;
import com.magrathea.trustengine.application.kms.encryption.profile.AesProfileException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;

/** Admits each deployment-selected scheme as a complete YAML document at startup. */
public final class SnakeYamlAesContentProfiles implements AesContentProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "encryptionScheme", "operations");
    private final Map<KeyHandle, AesContentProfile> selected;

    public SnakeYamlAesContentProfiles(Map<KeyHandle, byte[]> yaml) {
        selected = yaml.entrySet().stream().collect(Collectors.toUnmodifiableMap(
                Map.Entry::getKey, entry -> admit(entry.getValue().clone())));
    }

    @Override
    public Optional<AesContentProfile> selectedFor(KeyHandle keyHandle) {
        return Optional.ofNullable(selected.get(keyHandle));
    }

    private static AesContentProfile admit(byte[] document) {
        try {
            var fields = KmsProfileYaml.read(document);
            if (!fields.keySet().equals(FIELDS) || !"kms-content-encryption-v1".equals(fields.get("schemaVersion"))
                    || !(fields.get("encryptionScheme") instanceof String token)
                    || !(fields.get("operations") instanceof List<?> values)) throw invalid();
            var operations = EnumSet.noneOf(Operation.class);
            for (var value : values) {
                if (!(value instanceof String operation) || !operations.add(Operation.valueOf(operation))) throw invalid();
            }
            return new AesContentProfile(KmsProfileYaml.revision(document), KmsEncryptionScheme.fromWireToken(token),
                    operations);
        } catch (YamlEngineException | IllegalArgumentException exception) {
            throw invalid();
        }
    }

    private static AesProfileException invalid() {
        return new AesProfileException(AesProfileException.Reason.INVALID_DOCUMENT);
    }
}
