package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
/** Provider-neutral boundary for provider-scoped logical key-material destruction. */
public interface KeyMaterialDestructionPort {
    KeyMaterialDestructionReceipt destroy(KeyHandle keyHandle, DestructionOperationId operationId);
}
