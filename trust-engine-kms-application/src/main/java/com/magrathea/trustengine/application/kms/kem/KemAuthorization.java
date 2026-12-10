package com.magrathea.trustengine.application.kms.kem;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Governs a caller's operation against an exact admitted revision and managed identity. */
@FunctionalInterface
public interface KemAuthorization {
    boolean permits(String caller, KeyHandle key, KemProfile.Operation operation, KemProfile profile);
}
