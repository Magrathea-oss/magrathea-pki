package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

public record GenerateKeyResult(
        KeyHandle keyHandle,
        byte[] subjectPublicKeyInfo,
        KeyMetadata metadata
) {
    public GenerateKeyResult {
        subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
    }

    @Override
    public byte[] subjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }
}
