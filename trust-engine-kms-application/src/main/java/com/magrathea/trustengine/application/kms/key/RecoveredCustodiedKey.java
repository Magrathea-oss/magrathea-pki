package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;

/** Provider-neutral identity reconstructed from a committed custody recovery record. */
public record RecoveredCustodiedKey(
        KeyHandle keyHandle,
        byte[] subjectPublicKeyInfo,
        KeyMetadata metadata
) {
    public RecoveredCustodiedKey {
        subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
    }

    @Override
    public byte[] subjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }
}
