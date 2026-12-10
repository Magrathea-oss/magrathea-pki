package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.PrehashedDigestAlgorithm;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.PrehashedSigningProfile;
import com.magrathea.trustengine.application.kms.signing.profile.PrehashedSigningProfiles;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;

/** Admits exact prehashed signature and digest selections scoped to managed keys. */
public final class SnakeYamlPrehashedSigningProfiles implements PrehashedSigningProfiles {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "signatureAlgorithm", "digestAlgorithm");
    private final Map<KeyHandle, PrehashedSigningProfile> selected;

    public SnakeYamlPrehashedSigningProfiles(Map<KeyHandle, byte[]> yaml) {
        selected = yaml.entrySet().stream().collect(Collectors.toUnmodifiableMap(
                Map.Entry::getKey, entry -> admit(entry.getValue().clone())));
    }

    @Override
    public Optional<PrehashedSigningProfile> selectedFor(KeyHandle keyHandle) {
        return Optional.ofNullable(selected.get(keyHandle));
    }

    private static PrehashedSigningProfile admit(byte[] document) {
        try {
            var fields = KmsProfileYaml.read(document);
            if (!fields.keySet().equals(FIELDS) || !"kms-prehashed-signing-v1".equals(fields.get("schemaVersion"))
                    || !(fields.get("signatureAlgorithm") instanceof String signature)
                    || !(fields.get("digestAlgorithm") instanceof String digest)) throw invalid();
            var signatureAlgorithm = ContentSigningAlgorithm.findByWireToken(signature)
                    .orElseThrow(SnakeYamlPrehashedSigningProfiles::invalid);
            return new PrehashedSigningProfile(KmsProfileYaml.revision(document), signatureAlgorithm,
                    PrehashedDigestAlgorithm.valueOf(digest));
        } catch (YamlEngineException | IllegalArgumentException exception) {
            throw invalid();
        }
    }

    private static ContentProfileException invalid() {
        return new ContentProfileException(ContentProfileException.Reason.INVALID_DOCUMENT);
    }
}
