package com.magrathea.trustengine.application.kms.encryption.profile;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Optional;

/** Read boundary for the deployment-selected, admitted profile of a managed AES key. */
@FunctionalInterface
public interface AesContentProfiles {
    Optional<AesContentProfile> selectedFor(KeyHandle keyHandle);
}
