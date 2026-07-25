package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Authorizes completion of one already durable terminal-destruction operation. */
@FunctionalInterface
public interface KeyDestructionRecoveryAuthorizationPort {
    void authorize(
            String authenticatedRecoveryCallerIdentity,
            KeyHandle keyHandle,
            DestructionOperationId operationId);
}
