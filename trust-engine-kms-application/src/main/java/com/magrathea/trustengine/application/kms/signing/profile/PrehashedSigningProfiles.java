package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Optional;

/** Read boundary for the deployment-selected prehashed profile of a managed signing key. */
@FunctionalInterface
public interface PrehashedSigningProfiles {
    Optional<PrehashedSigningProfile> selectedFor(KeyHandle keyHandle);
}
