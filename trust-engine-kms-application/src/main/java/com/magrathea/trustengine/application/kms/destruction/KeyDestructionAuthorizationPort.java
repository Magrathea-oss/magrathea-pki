package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.KeyHandle;
/** Authorizes terminal destruction without embedding transport-specific security decisions. */
public interface KeyDestructionAuthorizationPort {
    void authorize(String authenticatedCallerIdentity, KeyHandle keyHandle);
}
