package com.magrathea.trustengine.application.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Outbound boundary for provider-neutral content signing. */
@FunctionalInterface
public interface ContentSigningProviderPort {
    byte[] signContent(KeyHandle keyHandle, ContentSigningAlgorithm algorithm, byte[] content);
}
