package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.Objects;
/** Generated asymmetric key result whose DER SubjectPublicKeyInfo is mandatory. */
public record GeneratedAsymmetricKey(
        KeyHandle keyHandle,
        byte[] subjectPublicKeyInfo,
        KeyMetadata metadata) implements GenerateKeyResult {
    public GeneratedAsymmetricKey {
        Objects.requireNonNull(keyHandle, "keyHandle");
        Objects.requireNonNull(subjectPublicKeyInfo, "subjectPublicKeyInfo");
        Objects.requireNonNull(metadata, "metadata");
        if (subjectPublicKeyInfo.length == 0) {
            throw new IllegalArgumentException("subjectPublicKeyInfo must not be empty");
        }
        subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
    }

    @Override
    public byte[] subjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }
}
