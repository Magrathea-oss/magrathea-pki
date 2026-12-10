package com.magrathea.trustengine.application.kms.kem;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Optional;

/** Deployment-selected, admitted KEM profile for a managed key. */
@FunctionalInterface
public interface KemProfiles {
    Optional<KemProfile> selectedFor(KeyHandle key);
}
