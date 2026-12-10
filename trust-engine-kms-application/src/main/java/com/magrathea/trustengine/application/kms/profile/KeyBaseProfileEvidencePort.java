package com.magrathea.trustengine.application.kms.profile;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Optional;

/** Durable, immutable evidence associating a custodied key with its exact base profile revision. */
public interface KeyBaseProfileEvidencePort {
    void bind(KeyHandle keyHandle, KeyBaseProfileRevision profileRevision);

    Optional<KeyBaseProfileRevision> revisionOf(KeyHandle keyHandle);
}
