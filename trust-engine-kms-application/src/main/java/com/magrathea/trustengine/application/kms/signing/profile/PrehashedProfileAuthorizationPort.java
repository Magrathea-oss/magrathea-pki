package com.magrathea.trustengine.application.kms.signing.profile;

import com.magrathea.trustengine.kms.key.KeyHandle;

/** Deployment authorization for the caller, target key and exact prehashed profile. */
@FunctionalInterface
public interface PrehashedProfileAuthorizationPort {
    boolean permitsSigning(String caller, KeyHandle key, PrehashedSigningProfile profile);
}
