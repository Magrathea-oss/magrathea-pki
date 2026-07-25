package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.Objects;
/** Generated secret-key result that exposes only its opaque handle and non-secret metadata. */
public record GeneratedSecretKey(
        KeyHandle keyHandle,
        KeyMetadata metadata) implements GenerateKeyResult {
    public GeneratedSecretKey {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(metadata, "metadata");
    }
}
