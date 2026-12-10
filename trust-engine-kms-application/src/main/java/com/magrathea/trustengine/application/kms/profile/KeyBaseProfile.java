package com.magrathea.trustengine.application.kms.profile;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Objects;
import java.util.Set;

/** Immutable admitted template. The algorithm token includes the exact key parameter set. */
public record KeyBaseProfile(KeyBaseProfileRevision revision, KmsKeyAlgorithm algorithm, Set<KmsKeyUsage> usages) {
    public KeyBaseProfile {
        Objects.requireNonNull(revision, "revision");
        Objects.requireNonNull(algorithm, "algorithm");
        usages = Set.copyOf(usages);
        if (usages.isEmpty()) throw new KeyBaseProfileException(KeyBaseProfileException.Reason.INVALID_DOCUMENT);
    }
}
