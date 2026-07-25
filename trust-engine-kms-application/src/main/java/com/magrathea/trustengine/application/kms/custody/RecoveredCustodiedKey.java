package com.magrathea.trustengine.application.kms.custody;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import java.util.Objects;
import java.util.Optional;
/** Provider-neutral identity reconstructed from a committed custody recovery record. */
public record RecoveredCustodiedKey(
        KeyHandle keyHandle,
        byte[] subjectPublicKeyInfo,
        KeyMetadata metadata,
        Optional<RecoveredSecretCustodyContext> secretCustodyContext
) {
    public RecoveredCustodiedKey {
        subjectPublicKeyInfo = subjectPublicKeyInfo.clone();
        secretCustodyContext = Objects.requireNonNull(secretCustodyContext, "secretCustodyContext");
    }

    public RecoveredCustodiedKey(
            KeyHandle keyHandle,
            byte[] subjectPublicKeyInfo,
            KeyMetadata metadata) {
        this(keyHandle, subjectPublicKeyInfo, metadata, Optional.empty());
    }

    @Override
    public byte[] subjectPublicKeyInfo() {
        return subjectPublicKeyInfo.clone();
    }
}
