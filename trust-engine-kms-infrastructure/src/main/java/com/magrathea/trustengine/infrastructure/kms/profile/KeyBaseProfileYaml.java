package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfile;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;

final class KeyBaseProfileYaml {
    private static final Set<String> FIELDS = Set.of("schemaVersion", "keyAlgorithm", "usages");

    static KeyBaseProfile decode(byte[] document) {
        try {
            var fields = KmsProfileYaml.read(document);
            if (!fields.keySet().equals(FIELDS)
                    || !"kms-key-base-v1".equals(fields.get("schemaVersion"))
                    || !(fields.get("keyAlgorithm") instanceof String token)
                    || !(fields.get("usages") instanceof List<?> values)) throw invalid();
            var algorithm = KmsKeyAlgorithm.findByWireToken(token).orElseThrow(KeyBaseProfileYaml::invalid);
            var usages = EnumSet.noneOf(KmsKeyUsage.class);
            for (var value : values) {
                if (!(value instanceof String usage)
                        || !usages.add(KmsKeyUsage.findByWireToken(usage).orElseThrow(KeyBaseProfileYaml::invalid))) {
                    throw invalid();
                }
            }
            return new KeyBaseProfile(new KeyBaseProfileRevision(KmsProfileYaml.revision(document)), algorithm, usages);
        } catch (YamlEngineException | IllegalArgumentException exception) {
            throw invalid();
        }
    }

    private static KeyBaseProfileException invalid() {
        return new KeyBaseProfileException(KeyBaseProfileException.Reason.INVALID_DOCUMENT);
    }
}
