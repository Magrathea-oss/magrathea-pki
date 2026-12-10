package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import java.security.PrivateKey;

/** Binds a JCA signing adapter to the selected Key Management custody implementation. */
@FunctionalInterface
public interface JcaSigningKeySource {
    PrivateKey loadSigningKey(KeyHandle handle, KmsKeyAlgorithm algorithm);
}
