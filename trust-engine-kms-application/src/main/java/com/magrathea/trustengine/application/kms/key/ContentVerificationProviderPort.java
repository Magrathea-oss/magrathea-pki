package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Outbound boundary for provider-neutral content-signature verification. */
@FunctionalInterface
public interface ContentVerificationProviderPort {
    ContentVerificationResult verifyContent(
            KeyHandle keyHandle,
            ContentSigningAlgorithm algorithm,
            byte[] content,
            byte[] signature);
}
