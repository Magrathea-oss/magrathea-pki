package com.magrathea.trustengine.application.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.Optional;

public interface KeyImportRepository {
    KeyHandle store(KeyMetadata keyMetadata, byte[] keyMaterial);

    Optional<KeyMetadata> findByHandle(KeyHandle keyHandle);
}
