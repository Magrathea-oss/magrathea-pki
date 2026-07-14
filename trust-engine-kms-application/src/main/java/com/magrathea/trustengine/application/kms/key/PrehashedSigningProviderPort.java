package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.Sha256PrehashedDigest;

/** Outbound provider-neutral boundary for signing a domain-validated SHA-256 digest. */
@FunctionalInterface
public interface PrehashedSigningProviderPort {
    byte[] signPrehashed(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            Sha256PrehashedDigest digest);
}
