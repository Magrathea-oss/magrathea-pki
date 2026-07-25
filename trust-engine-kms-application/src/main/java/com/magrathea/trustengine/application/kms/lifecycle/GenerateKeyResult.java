package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
/** Provider-neutral generated-key result with material-safe asymmetric and secret variants. */
public sealed interface GenerateKeyResult permits GeneratedAsymmetricKey, GeneratedSecretKey {
    KeyHandle keyHandle();

    KeyMetadata metadata();
}
