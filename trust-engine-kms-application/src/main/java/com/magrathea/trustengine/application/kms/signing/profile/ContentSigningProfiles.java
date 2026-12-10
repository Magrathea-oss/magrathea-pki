package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Optional;

/** Reads the currently selected content profile for an opaque managed key handle. */
@FunctionalInterface
public interface ContentSigningProfiles {
    Optional<ContentSigningProfile> selectedFor(KeyHandle keyHandle);
}
