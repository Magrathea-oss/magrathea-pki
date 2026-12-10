package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfile.Operation;
import com.magrathea.trustengine.application.kms.signing.profile.ContentSigningProfiles;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;

/** Immutable startup catalog of the admitted content profile selected for each managed key. */
public final class SnakeYamlContentSigningProfiles implements ContentSigningProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "signatureAlgorithm", "operations");
    private final Map<KeyHandle, ContentSigningProfile> selected;

    public SnakeYamlContentSigningProfiles(Map<KeyHandle, byte[]> yaml) {
        selected = yaml.entrySet().stream().collect(Collectors.toUnmodifiableMap(
                Map.Entry::getKey, entry -> admit(entry.getValue().clone())));
    }

    @Override
    public Optional<ContentSigningProfile> selectedFor(KeyHandle keyHandle) {
        return Optional.ofNullable(selected.get(keyHandle));
    }

    private static ContentSigningProfile admit(byte[] document) {
        try {
            var fields = KmsProfileYaml.read(document);
            if (!fields.keySet().equals(FIELDS) || !"kms-content-signing-v1".equals(fields.get("schemaVersion"))
                    || !(fields.get("signatureAlgorithm") instanceof String token)
                    || !(fields.get("operations") instanceof List<?> values)) throw invalid();
            var algorithm = ContentSigningAlgorithm.findByWireToken(token).orElseThrow(SnakeYamlContentSigningProfiles::invalid);
            var operations = EnumSet.noneOf(Operation.class);
            for (var value : values) {
                if (!(value instanceof String operation) || !operations.add(Operation.valueOf(operation))) throw invalid();
            }
            return new ContentSigningProfile(KmsProfileYaml.revision(document), algorithm, operations);
        } catch (YamlEngineException | IllegalArgumentException exception) {
            throw invalid();
        }
    }

    private static ContentProfileException invalid() {
        return new ContentProfileException(ContentProfileException.Reason.INVALID_DOCUMENT);
    }
}
