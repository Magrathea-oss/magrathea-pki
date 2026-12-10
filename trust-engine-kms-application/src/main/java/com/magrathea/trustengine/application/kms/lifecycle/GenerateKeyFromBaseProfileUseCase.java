package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfile;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileAuthorizationPort;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileCatalog;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileEvidencePort;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/** Resolves and authorizes an exact key template before starting managed generation.
 * Traceability: REQ-KMS-KEY-BASE-PROFILE-001, features/kms/key-base-profiles.feature, ARC42 A.9.
 */
public final class GenerateKeyFromBaseProfileUseCase {
    private final KeyBaseProfileCatalog catalog;
    private final KeyBaseProfileAuthorizationPort authorization;
    private final KeyBaseProfileEvidencePort evidence;
    private final GenerateKeyUseCase generator;

    public GenerateKeyFromBaseProfileUseCase(KeyBaseProfileCatalog catalog, KeyBaseProfileAuthorizationPort authorization,
            KeyBaseProfileEvidencePort evidence, GenerateKeyUseCase generator) {
        this.catalog = Objects.requireNonNull(catalog, "catalog");
        this.authorization = Objects.requireNonNull(authorization, "authorization");
        this.evidence = Objects.requireNonNull(evidence, "evidence");
        this.generator = Objects.requireNonNull(generator, "generator");
    }

    public List<KeyBaseProfile> availableTo(String caller) {
        if (caller == null || caller.isBlank()) throw denied();
        return catalog.list().stream()
                .filter(profile -> authorization.permitsGeneration(caller, profile))
                .filter(generator::canGenerate)
                .sorted(Comparator.comparing(profile -> profile.revision().value()))
                .toList();
    }

    public GeneratedProfiledKey generate(String caller, KeyBaseProfileRevision requested, String label) {
        if (caller == null || caller.isBlank()) throw denied();
        if (requested == null) {
            throw new KeyBaseProfileException(KeyBaseProfileException.Reason.PROFILE_UNAVAILABLE);
        }
        var profile = catalog.find(requested).filter(candidate -> candidate.revision().equals(requested))
                .orElseThrow(() -> new KeyBaseProfileException(KeyBaseProfileException.Reason.PROFILE_UNAVAILABLE));
        if (!authorization.permitsGeneration(caller, profile)) throw denied();
        var key = generator.generateProfiled(new GenerateKeyCommand(caller, profile.algorithm(), profile.usages(), label),
                handle -> evidence.bind(handle, profile.revision()));
        return new GeneratedProfiledKey(key, profile.revision());
    }

    private static KeyBaseProfileException denied() {
        return new KeyBaseProfileException(KeyBaseProfileException.Reason.PROFILE_DENIED);
    }

    public record GeneratedProfiledKey(GenerateKeyResult key, KeyBaseProfileRevision profileRevision) {
    }

}
